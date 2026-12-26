// SPDX-License-Identifier: GPL-3.0-or-later
//
// idroid-fairplayd: on-device offline FairPlay IPA decryption for iDroid.
//
// It is a normal rootless package LaunchDaemon on 127.0.0.1:6968.  The package's
// AuthCompat.dylib uses it only for the App Store install path when a FairPlay
// authorization has been imported.  No Apple binary is bundled: the work key is derived
// from the user's own .fpauth (Apple Silicon Mac export) or 16-byte iPhone credential,
// exactly as iOSStore's fairplay/ engine does, and the input IPA is never modified.
//
// State (root only):
//   <state>/fairplay/authorization.fpauth          exported Mac authorization (0600)
//   <state>/fairplay/credentials/<sha256>.bin       ipadecrypt 16-byte credentials (0600)
//   <state>/fairplay/work/<id>.source.ipa           temporary downloaded IPA
//   <state>/fairplay/work/<id>.ipa                  decrypted IPA served to appstored
//
// The daemon also has command-line verbs for the same operations so a user can import
// a key without a UI: import, status, erase, decrypt.

#import <Foundation/Foundation.h>

#include <arpa/inet.h>
#include <algorithm>
#include <dirent.h>
#include <optional>
#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include "core/crypto.h"
#include "core/error.h"
#include "core/fmt.h"
#include "fairplay/fairplay_api.h"
#include "fairplay/fairplay_authorization.h"
#include "fairplay/fairplay_credential.h"

#ifndef IDROID_PKG_VERSION
#define IDROID_PKG_VERSION "0.5.0"
#endif

namespace {

constexpr uint16_t kDefaultPort = 6968;
constexpr const char* kDefaultStateDir = "/var/jb/var/db/idroid-auth";
constexpr const char* kLogPath = "/var/jb/tmp/fairplayd.log";
constexpr const char* kLogBackupPath = "/var/jb/tmp/fairplayd.log.1";
constexpr off_t kLogMaxBytes = 512 * 1024;
constexpr size_t kMaxImportBytes = 16u << 20;
constexpr size_t kMaxHttpBodyBytes = 16u << 20;
constexpr int kJobTtlSeconds = 30 * 60;

std::string g_state_dir = kDefaultStateDir;
uint16_t g_port = kDefaultPort;
std::atomic<bool> g_stop{false};
std::atomic<bool> g_log_stderr{false};

std::mutex g_log_mu;
FILE* g_log_fp = nullptr;

void logf(const char* fmt, ...) {
  struct timeval tv{};
  gettimeofday(&tv, nullptr);
  struct tm tmb{};
  localtime_r(&tv.tv_sec, &tmb);
  char line[2048];
  int off = snprintf(line, sizeof(line), "[%02d:%02d:%02d.%03d] ", tmb.tm_hour, tmb.tm_min,
                     tmb.tm_sec, static_cast<int>(tv.tv_usec / 1000));
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(line + off, sizeof(line) - static_cast<size_t>(off), fmt, ap);
  va_end(ap);
  size_t n = strlen(line);
  if (n + 1 < sizeof(line)) {
    line[n++] = '\n';
    line[n] = '\0';
  }
  std::lock_guard<std::mutex> lk(g_log_mu);
  if (g_log_fp) fputs(line, g_log_fp);
  if (g_log_stderr || !g_log_fp) fputs(line, stderr);
  if (g_log_fp) fflush(g_log_fp);
}

void log_open() {
  std::lock_guard<std::mutex> lk(g_log_mu);
  struct stat st{};
  if (stat(kLogPath, &st) == 0 && st.st_size >= kLogMaxBytes) {
    rename(kLogPath, kLogBackupPath);
  }
  g_log_fp = fopen(kLogPath, "a");
  if (g_log_fp) chmod(kLogPath, 0644);
}

void log_close() {
  std::lock_guard<std::mutex> lk(g_log_mu);
  if (g_log_fp) fclose(g_log_fp);
  g_log_fp = nullptr;
}

int64_t now_ms() {
  struct timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

std::string hex_lower(const uint8_t* data, size_t n) {
  static const char* k = "0123456789abcdef";
  std::string s;
  s.resize(n * 2);
  for (size_t i = 0; i < n; ++i) {
    s[2 * i] = k[data[i] >> 4];
    s[2 * i + 1] = k[data[i] & 15];
  }
  return s;
}

std::string path_join(const std::string& a, const std::string& b) {
  if (a.empty()) return b;
  if (a.back() == '/') return a + b;
  return a + "/" + b;
}

bool file_exists(const std::string& path) {
  struct stat st{};
  return stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

bool ensure_state_dir(const std::string& path) {
  struct stat st{};
  if (stat(path.c_str(), &st) == 0) return S_ISDIR(st.st_mode);
  if (mkdir(path.c_str(), 0755) == 0) return true;
  return errno == EEXIST && stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

bool ensure_private_dir(const std::string& path) {
  struct stat st{};
  if (stat(path.c_str(), &st) != 0) {
    if (mkdir(path.c_str(), 0700) != 0) {
      if (errno != EEXIST || stat(path.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) return false;
    } else {
      chmod(path.c_str(), 0700);
      if (stat(path.c_str(), &st) != 0) return false;
    }
  }
  if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid()) return false;
  if ((st.st_mode & 0077) != 0) {
    if (chmod(path.c_str(), 0700) != 0) return false;
    if (stat(path.c_str(), &st) != 0) return false;
  }
  return (st.st_mode & 0077) == 0;
}

std::string fairplay_dir() { return path_join(g_state_dir, "fairplay"); }
std::string work_dir() { return path_join(fairplay_dir(), "work"); }

bool prepare_fairplay_dirs() {
  // The state directory is shared with anisetted and normally 0755: do not make it
  // private or change another daemon's directory.  Only our own two directories are
  // required to be 0700.
  if (!ensure_state_dir(g_state_dir)) return false;
  return ensure_private_dir(fairplay_dir()) && ensure_private_dir(work_dir());
}

std::string ensure_token() {
  uint8_t b[16];
  arc4random_buf(b, sizeof b);
  return hex_lower(b, sizeof b);
}

// ---------------------------------------------------------------------------
// Authorization state
// ---------------------------------------------------------------------------

struct AuthInfo {
  bool authorization_file = false;
  bool authorization_valid = false;
  std::string authorization_error;
  size_t credentials = 0;
  bool available = false;
};

AuthInfo auth_info() {
  AuthInfo out;
  std::string path = ipa::fairplay::authorization_saved_path_for(g_state_dir);
  out.authorization_file = file_exists(path);
  if (out.authorization_file) {
    try {
      out.authorization_valid = ipa::fairplay::authorization_saved_available(g_state_dir);
    } catch (const std::exception& e) {
      out.authorization_error = e.what();
    } catch (...) {
      out.authorization_error = "authorization parse failed";
    }
  }
  try {
    out.credentials = ipa::fairplay::credentials_saved_load(g_state_dir).size();
  } catch (...) {
    out.credentials = 0;
  }
  out.available = out.authorization_valid || out.credentials > 0;
  return out;
}

bool import_authorization_bytes(const std::vector<uint8_t>& bytes, bool replace, std::string* error) {
  if (bytes.empty() || bytes.size() > kMaxImportBytes) {
    if (error) *error = "invalid authorization size";
    return false;
  }
  if (!ensure_private_dir(fairplay_dir())) {
    if (error) *error = "cannot prepare authorization directory";
    return false;
  }
  std::string staged = path_join(fairplay_dir(), ".import.fpauth");
  unlink(staged.c_str());
  int fd = open(staged.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) {
    if (error) *error = "cannot stage authorization";
    return false;
  }
  size_t off = 0;
  bool ok = true;
  while (off < bytes.size()) {
    ssize_t w = write(fd, bytes.data() + off, bytes.size() - off);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) { ok = false; break; }
    off += static_cast<size_t>(w);
  }
  if (ok && fchmod(fd, 0600) != 0) ok = false;
  close(fd);
  if (!ok) {
    unlink(staged.c_str());
    if (error) *error = "cannot write staged authorization";
    return false;
  }
  try {
    ipa::fairplay::authorization_import_saved(g_state_dir, staged, replace);
  } catch (const std::exception& e) {
    unlink(staged.c_str());
    if (error) *error = e.what();
    return false;
  }
  unlink(staged.c_str());
  return true;
}

bool import_credential_bytes(const std::vector<uint8_t>& bytes, std::string* error) {
  try {
    ipa::fairplay::credential_import_saved(g_state_dir, ipa::BytesView(bytes.data(), bytes.size()));
    return true;
  } catch (const std::exception& e) {
    if (error) *error = e.what();
    return false;
  }
}

size_t erase_authorization() {
  size_t removed = 0;
  std::string path = ipa::fairplay::authorization_saved_path_for(g_state_dir);
  if (unlink(path.c_str()) == 0) ++removed;
  removed += ipa::fairplay::credentials_remove_saved(g_state_dir);
  return removed;
}

// ---------------------------------------------------------------------------
// Jobs: download -> offline decrypt -> serve to appstored
// ---------------------------------------------------------------------------

struct Job {
  std::string id;
  std::string state = "running";  // running | ready | failed
  std::string error;
  std::string path;
  uint64_t size = 0;
  uint64_t encrypted_images = 0;
  uint64_t decrypted_pages = 0;
  bool plaintext_verified = false;
  bool passthrough = false;
  std::string sha256;
  uint64_t item_id = 0;
  std::string bundle_id;
  int64_t created_ms = 0;
  int64_t updated_ms = 0;
  int64_t last_access_ms = 0;
  bool removed = false;
};

std::map<std::string, Job> g_jobs;
std::mutex g_jobs_mu;

std::string job_url(const std::string& id) {
  return "http://127.0.0.1:" + std::to_string(g_port) + "/v1/fairplay/asset/" + id;
}

NSDictionary* job_status_json(const Job& j) {
  NSMutableDictionary* d = [NSMutableDictionary dictionary];
  d[@"ok"] = @YES;
  d[@"id"] = [NSString stringWithUTF8String:j.id.c_str()];
  d[@"state"] = [NSString stringWithUTF8String:j.state.c_str()];
  if (!j.error.empty())
    d[@"error"] = [NSString stringWithUTF8String:j.error.c_str()];
  else
    d[@"error"] = [NSNull null];
  d[@"bytes"] = @(j.size);
  d[@"encrypted_images"] = @(j.encrypted_images);
  d[@"decrypted_pages"] = @(j.decrypted_pages);
  d[@"plaintext_verified"] = @(j.plaintext_verified);
  d[@"passthrough"] = @(j.passthrough);
  if (!j.sha256.empty()) d[@"sha256"] = [NSString stringWithUTF8String:j.sha256.c_str()];
  if (j.state == "ready" && !j.id.empty())
    d[@"url"] = [NSString stringWithUTF8String:job_url(j.id).c_str()];
  d[@"item_id"] = [NSString stringWithFormat:@"%llu", static_cast<unsigned long long>(j.item_id)];
  if (!j.bundle_id.empty())
    d[@"bundle_id"] = [NSString stringWithUTF8String:j.bundle_id.c_str()];
  return d;
}

void update_job(const std::string& id, const Job& value) {
  std::lock_guard<std::mutex> lk(g_jobs_mu);
  g_jobs[id] = value;
}

void cleanup_jobs(bool remove_all) {
  int64_t now = now_ms();
  std::vector<std::string> files;
  {
    std::lock_guard<std::mutex> lk(g_jobs_mu);
    for (auto it = g_jobs.begin(); it != g_jobs.end();) {
      Job& j = it->second;
      bool idle = (j.state == "ready" || j.state == "failed") &&
                  (now - std::max(j.updated_ms, j.last_access_ms) > int64_t(kJobTtlSeconds) * 1000);
      if (remove_all || idle) {
        if (!j.path.empty()) files.push_back(j.path);
        it = g_jobs.erase(it);
      } else {
        ++it;
      }
    }
  }
  for (const auto& p : files) unlink(p.c_str());
}

std::string hash_file_sha256(const std::string& path) {
  int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return "";
  ipa::crypto::Sha256 sha;
  std::vector<uint8_t> buf(1 << 20);
  for (;;) {
    ssize_t n = read(fd, buf.data(), buf.size());
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) { close(fd); return ""; }
    if (n == 0) break;
    sha.update(buf.data(), static_cast<size_t>(n));
  }
  close(fd);
  auto digest = sha.finish();
  return hex_lower(digest.data(), digest.size());
}

bool download_to_file(const std::string& url_text,
                      const std::vector<std::pair<std::string, std::string>>& headers,
                      const std::string& destination, std::string* error) {
  @autoreleasepool {
    NSString* url_string = [NSString stringWithUTF8String:url_text.c_str()];
    NSURL* url = url_string.length ? [NSURL URLWithString:url_string] : nil;
    if (!url || !url.scheme.length || !url.host.length) {
      if (error) *error = "invalid source URL";
      return false;
    }
    NSURLSessionConfiguration* config = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    config.timeoutIntervalForRequest = 120.0;
    config.timeoutIntervalForResource = 3600.0;
    config.HTTPShouldSetCookies = NO;
    config.HTTPCookieAcceptPolicy = NSHTTPCookieAcceptPolicyNever;
    config.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    NSURLSession* session = [NSURLSession sessionWithConfiguration:config];

    NSMutableURLRequest* request = [NSMutableURLRequest requestWithURL:url];
    request.HTTPMethod = @"GET";
    request.timeoutInterval = 3600.0;
    for (const auto& kv : headers) {
      if (kv.first.empty() || kv.first.find('\r') != std::string::npos ||
          kv.first.find('\n') != std::string::npos || kv.second.find('\r') != std::string::npos ||
          kv.second.find('\n') != std::string::npos)
        continue;
      [request setValue:[NSString stringWithUTF8String:kv.second.c_str()]
    forHTTPHeaderField:[NSString stringWithUTF8String:kv.first.c_str()]];
    }

    __block std::string local_error;
    __block long status = 0;
    __block bool moved = false;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLSessionDownloadTask* task = [session
        downloadTaskWithRequest:request
              completionHandler:^(NSURL* location, NSURLResponse* response, NSError* err) {
                @autoreleasepool {
                  if ([response isKindOfClass:[NSHTTPURLResponse class]])
                    status = [(NSHTTPURLResponse*)response statusCode];
                  if (err) {
                    local_error = std::string([[err localizedDescription] UTF8String] ?: "download failed");
                  } else if (!location) {
                    local_error = "download produced no file";
                  } else if (status && status != 200) {
                    local_error = "download HTTP " + std::to_string(status);
                  } else {
                    unlink(destination.c_str());
                    if (rename(location.path.fileSystemRepresentation, destination.c_str()) != 0) {
                      local_error = "cannot save download (errno " + std::to_string(errno) + ")";
                    } else {
                      moved = true;
                    }
                  }
                  dispatch_semaphore_signal(sem);
                }
              }];
    [task resume];
    dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, int64_t(3600) * NSEC_PER_SEC);
    if (dispatch_semaphore_wait(sem, deadline) != 0) {
      [task cancel];
      [session finishTasksAndInvalidate];
      if (error) *error = "download timed out";
      return false;
    }
    [session finishTasksAndInvalidate];
    if (!local_error.empty()) {
      if (error) *error = local_error;
      return false;
    }
    if (!moved) {
      if (error) *error = "download did not finish";
      return false;
    }
    return true;
  }
}

// Try the exported Mac authorization first; if it does not cover this IPA, fall back to
// the 16-byte iPhone credential, the same preference as iOSStore's engine.
bool decrypt_once(const std::string& source, const std::string& output,
                  const std::optional<std::string>& report,
                  ipa::fairplay::IpaDecryptResult* result, std::string* error,
                  bool* passthrough) {
  if (passthrough) *passthrough = false;
  bool have_authorization = false;
  bool have_credential = false;
  try { have_authorization = ipa::fairplay::authorization_saved_available(g_state_dir); } catch (...) {}
  try { have_credential = ipa::fairplay::credentials_saved_available(g_state_dir); } catch (...) {}
  if (!have_authorization && !have_credential) {
    if (error) *error = "no FairPlay authorization imported";
    return false;
  }
  try {
    if (have_authorization) {
      try {
        *result = ipa::fairplay::decrypt_ipa_with_authorization(
            source, output, ipa::fairplay::authorization_saved_path_for(g_state_dir), report, false);
        return true;
      } catch (const ipa::Error& e) {
        bool fallback = e.is(ipa::ErrorKind::AuthorizationMissing) ||
                        e.is(ipa::ErrorKind::AuthorizationInvalid) ||
                        e.is(ipa::ErrorKind::AuthorizationNoMatch);
        if (!(fallback && have_credential)) throw;
      }
    }
    if (have_credential) {
      *result = ipa::fairplay::decrypt_ipa_with_credentials(source, output, g_state_dir, report, false);
      return true;
    }
  } catch (const ipa::Error& e) {
    if (e.chain_contains("no supported encrypted Mach-O images") ||
        e.chain_contains("contains no supported encrypted Mach-O images")) {
      if (passthrough) *passthrough = true;
      if (error) error->clear();
      return false;
    }
    if (error) *error = e.full();
    return false;
  } catch (const std::exception& e) {
    if (error) *error = e.what();
    return false;
  }
  if (error) *error = "no FairPlay authorization matches this IPA";
  return false;
}

void job_worker(std::string id, std::string url_text,
                std::vector<std::pair<std::string, std::string>> headers, uint64_t item_id,
                std::string bundle_id) {
  @autoreleasepool {
    std::string source = path_join(work_dir(), id + ".source.ipa");
    std::string output = path_join(work_dir(), id + ".ipa");
    unlink(source.c_str());
    unlink(output.c_str());

    Job job;
    {
      std::lock_guard<std::mutex> lk(g_jobs_mu);
      auto it = g_jobs.find(id);
      if (it == g_jobs.end()) return;
      job = it->second;
    }
    int64_t started = now_ms();

    std::string err;
    bool downloaded = download_to_file(url_text, headers, source, &err);
    if (!downloaded) {
      job.state = "failed";
      job.error = "download: " + err;
      job.updated_ms = job.last_access_ms = now_ms();
      update_job(id, job);
      logf("FAIL   id=%s item=%llu bundle=%s download: %s", id.c_str(),
           static_cast<unsigned long long>(item_id), bundle_id.c_str(), err.c_str());
      unlink(source.c_str());
      return;
    }
    struct stat source_st{};
    if (stat(source.c_str(), &source_st) != 0 || source_st.st_size <= 0) {
      job.state = "failed";
      job.error = "downloaded IPA is empty";
      job.updated_ms = job.last_access_ms = now_ms();
      update_job(id, job);
      unlink(source.c_str());
      return;
    }
    logf("DL     id=%s item=%llu bundle=%s bytes=%lld", id.c_str(),
         static_cast<unsigned long long>(item_id), bundle_id.c_str(), static_cast<long long>(source_st.st_size));

    ipa::fairplay::IpaDecryptResult result{};
    bool passthrough = false;
    err.clear();
    bool ok = decrypt_once(source, output, std::nullopt, &result, &err, &passthrough);
    struct stat output_st{};
    if (!ok && passthrough) {
      // The IPA carries no encrypted Mach-O image: serve the untouched download.
      unlink(output.c_str());
      if (rename(source.c_str(), output.c_str()) != 0) {
        job.state = "failed";
        job.error = std::string("passthrough rename failed: ") + strerror(errno);
        job.updated_ms = job.last_access_ms = now_ms();
        update_job(id, job);
        unlink(source.c_str());
        return;
      }
      job.passthrough = true;
      job.plaintext_verified = false;
      job.encrypted_images = 0;
      job.decrypted_pages = 0;
      job.sha256 = hash_file_sha256(output);
    } else if (!ok) {
      job.state = "failed";
      job.error = err.empty() ? "decryption failed" : err;
      job.updated_ms = job.last_access_ms = now_ms();
      update_job(id, job);
      logf("FAIL   id=%s item=%llu bundle=%s decrypt: %s", id.c_str(),
           static_cast<unsigned long long>(item_id), bundle_id.c_str(), job.error.c_str());
      unlink(source.c_str());
      unlink(output.c_str());
      return;
    } else {
      job.passthrough = false;
      job.plaintext_verified = result.plaintext_verified;
      job.encrypted_images = result.encrypted_images;
      job.decrypted_pages = result.decrypted_pages;
      job.sha256 = result.output_sha256;
      unlink(source.c_str());
    }

    if (stat(output.c_str(), &output_st) != 0 || output_st.st_size <= 0) {
      job.state = "failed";
      job.error = "decrypted IPA is missing";
      job.updated_ms = job.last_access_ms = now_ms();
      update_job(id, job);
      unlink(output.c_str());
      return;
    }
    job.path = output;
    job.size = static_cast<uint64_t>(output_st.st_size);
    job.state = "ready";
    job.error.clear();
    job.updated_ms = job.last_access_ms = now_ms();
    update_job(id, job);
    logf("READY  id=%s item=%llu bundle=%s bytes=%llu images=%llu pages=%llu plaintext_verified=%d passthrough=%d ms=%lld",
         id.c_str(), static_cast<unsigned long long>(item_id), bundle_id.c_str(),
         static_cast<unsigned long long>(job.size),
         static_cast<unsigned long long>(job.encrypted_images),
         static_cast<unsigned long long>(job.decrypted_pages),
         job.plaintext_verified ? 1 : 0, job.passthrough ? 1 : 0,
         static_cast<long long>(now_ms() - started));
  }
}

// ---------------------------------------------------------------------------
// HTTP server
// ---------------------------------------------------------------------------

struct HttpRequest {
  std::string method;
  std::string target;
  std::string path;
  std::string query;
  std::map<std::string, std::string> headers;
  std::vector<uint8_t> body;
};

bool send_all(int fd, const void* data, size_t len) {
  const uint8_t* p = static_cast<const uint8_t*>(data);
  while (len) {
    ssize_t w = send(fd, p, len, MSG_NOSIGNAL);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) return false;
    p += w;
    len -= static_cast<size_t>(w);
  }
  return true;
}

void reply_raw(int fd, int code, const char* reason, const char* content_type,
               const void* body, size_t len, const char* extra = nullptr) {
  char hdr[1024];
  int hlen = snprintf(hdr, sizeof(hdr),
                      "HTTP/1.1 %d %s\r\n"
                      "Content-Type: %s\r\n"
                      "Content-Length: %zu\r\n"
                      "Cache-Control: no-store\r\n"
                      "Connection: close\r\n"
                      "%s\r\n",
                      code, reason, content_type, len, extra ? extra : "");
  send_all(fd, hdr, static_cast<size_t>(hlen));
  if (body && len) send_all(fd, body, len);
}

void reply_json(int fd, int code, const char* reason, NSDictionary* object) {
  NSData* d = [NSJSONSerialization dataWithJSONObject:object options:0 error:nil];
  if (!d) {
    const char* err = "{\"error\":\"json encode failed\"}";
    reply_raw(fd, 500, "Internal Server Error", "application/json", err, strlen(err));
    return;
  }
  reply_raw(fd, code, reason, "application/json", d.bytes, d.length);
}

std::string lower_ascii(std::string s) {
  for (char& c : s)
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
  return s;
}

bool parse_http_request(int fd, HttpRequest* out) {
  std::vector<uint8_t> buf;
  buf.reserve(4096);
  uint8_t tmp[4096];
  size_t header_end = std::string::npos;
  size_t content_length = 0;
  bool have_headers = false;
  while (true) {
    if (!have_headers) {
      std::string_view sv(reinterpret_cast<const char*>(buf.data()), buf.size());
      size_t pos = sv.find("\r\n\r\n");
      if (pos != std::string_view::npos) {
        header_end = pos + 4;
        std::string hdrs(sv.substr(0, pos));
        size_t eol = hdrs.find("\r\n");
        if (eol == std::string::npos) return false;
        std::string line = hdrs.substr(0, eol);
        size_t sp1 = line.find(' ');
        size_t sp2 = sp1 == std::string::npos ? std::string::npos : line.find(' ', sp1 + 1);
        if (sp1 == std::string::npos || sp2 == std::string::npos) return false;
        out->method = line.substr(0, sp1);
        out->target = line.substr(sp1 + 1, sp2 - sp1 - 1);
        size_t q = out->target.find('?');
        out->path = out->target.substr(0, q);
        if (q != std::string::npos) out->query = out->target.substr(q + 1);
        size_t lp = eol;
        while (lp != std::string::npos) {
          size_t start = lp + 2;
          size_t next = hdrs.find("\r\n", start);
          std::string h = next == std::string::npos ? hdrs.substr(start) : hdrs.substr(start, next - start);
          size_t colon = h.find(':');
          if (colon != std::string::npos) {
            std::string key = lower_ascii(h.substr(0, colon));
            std::string val = h.substr(colon + 1);
            size_t s = 0;
            while (s < val.size() && (val[s] == ' ' || val[s] == '\t')) ++s;
            if (key == "content-length") {
              content_length = static_cast<size_t>(strtoull(val.c_str() + s, nullptr, 10));
              if (content_length > kMaxHttpBodyBytes) return false;
            }
            out->headers[key] = val.substr(s);
          }
          lp = next;
        }
        have_headers = true;
      } else if (buf.size() > 65536) {
        return false;
      }
    }
    if (have_headers && buf.size() >= header_end + content_length) break;
    ssize_t r = read(fd, tmp, sizeof(tmp));
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return false;
    buf.insert(buf.end(), tmp, tmp + r);
    if (!have_headers && buf.size() > 65536) return false;
  }
  if (header_end == std::string::npos) return false;
  if (content_length)
    out->body.assign(buf.begin() + static_cast<std::ptrdiff_t>(header_end),
                     buf.begin() + static_cast<std::ptrdiff_t>(header_end + content_length));
  return true;
}

std::string query_param(const std::string& query, const std::string& key) {
  if (query.empty()) return "";
  size_t pos = 0;
  while (pos <= query.size()) {
    size_t amp = query.find('&', pos);
    std::string pair = amp == std::string::npos ? query.substr(pos) : query.substr(pos, amp - pos);
    size_t eq = pair.find('=');
    if (eq != std::string::npos && pair.substr(0, eq) == key) return pair.substr(eq + 1);
    if (amp == std::string::npos) break;
    pos = amp + 1;
  }
  return "";
}

NSDictionary* parse_json_body(const std::vector<uint8_t>& body) {
  if (body.empty()) return nil;
  NSData* d = [NSData dataWithBytes:body.data() length:body.size()];
  id o = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
  return [o isKindOfClass:[NSDictionary class]] ? (NSDictionary*)o : nil;
}

uint64_t parse_u64_obj(id obj) {
  if ([obj isKindOfClass:[NSNumber class]]) return [(NSNumber*)obj unsignedLongLongValue];
  if ([obj isKindOfClass:[NSString class]]) {
    const char* str = [(NSString*)obj UTF8String];
    return str ? strtoull(str, nullptr, 10) : 0;
  }
  return 0;
}

void handle_status(int fd) {
  AuthInfo a = auth_info();
  NSMutableDictionary* d = [NSMutableDictionary dictionary];
  d[@"ok"] = @YES;
  d[@"available"] = @(a.available);
  d[@"authorization"] = @(a.authorization_valid);
  d[@"authorization_file"] = @(a.authorization_file);
  d[@"credentials"] = @(a.credentials);
  if (!a.authorization_error.empty())
    d[@"authorization_error"] = [NSString stringWithUTF8String:a.authorization_error.c_str()];
  reply_json(fd, 200, "OK", d);
}

void handle_import(int fd, const HttpRequest& rq) {
  bool replace = query_param(rq.query, "replace") == "1";
  std::string err;
  bool ok = false;
  const char* kind = "authorization";
  if (rq.body.size() == 16) {
    kind = "credential";
    ok = import_credential_bytes(rq.body, &err);
  } else {
    ok = import_authorization_bytes(rq.body, replace, &err);
  }
  if (!ok) {
    reply_json(fd, 400, "Bad Request", @{@"ok": @NO,
                                          @"error": [NSString stringWithUTF8String:err.c_str()]});
    logf("IMPORT failed kind=%s bytes=%zu", kind, rq.body.size());
    return;
  }
  logf("IMPORT ok kind=%s bytes=%zu", kind, rq.body.size());
  reply_json(fd, 200, "OK", @{@"ok": @YES, @"kind": [NSString stringWithUTF8String:kind]});
}

size_t clear_work_files() {
  size_t removed = 0;
  DIR* d = opendir(work_dir().c_str());
  if (d) {
    struct dirent* e;
    while ((e = readdir(d)) != nullptr) {
      if (e->d_name[0] == '.') continue;
      std::string p = path_join(work_dir(), e->d_name);
      if (unlink(p.c_str()) == 0) ++removed;
    }
    closedir(d);
  }
  return removed;
}

void handle_erase(int fd) {
  size_t removed = erase_authorization();
  {
    std::lock_guard<std::mutex> lk(g_jobs_mu);
    g_jobs.clear();
  }
  // Remove all work files; these are plaintext IPAs once decrypted.
  clear_work_files();
  logf("ERASE removed=%zu", removed);
  reply_json(fd, 200, "OK", @{@"ok": @YES, @"removed": @(removed)});
}

bool serve_job_file(int fd, const std::string& id, const HttpRequest& rq) {
  Job job;
  {
    std::lock_guard<std::mutex> lk(g_jobs_mu);
    auto it = g_jobs.find(id);
    if (it == g_jobs.end()) return false;
    job = it->second;
    it->second.last_access_ms = now_ms();
  }
  if (job.state != "ready" || job.path.empty()) {
    reply_json(fd, 409, "Conflict", @{@"ok": @NO, @"error": @"asset is not ready"});
    return true;
  }
  int file_fd = open(job.path.c_str(), O_RDONLY | O_CLOEXEC);
  if (file_fd < 0) {
    reply_json(fd, 404, "Not Found", @{@"ok": @NO, @"error": @"asset file missing"});
    return true;
  }
  struct stat st{};
  if (fstat(file_fd, &st) != 0) {
    close(file_fd);
    reply_json(fd, 500, "Internal Server Error", @{@"ok": @NO, @"error": @"stat failed"});
    return true;
  }
  uint64_t size = static_cast<uint64_t>(st.st_size);
  uint64_t start = 0, end = size ? size - 1 : 0;
  bool have_range = false;
  int code = 200;
  const char* reason = "OK";
  auto rit = rq.headers.find("range");
  if (rit != rq.headers.end() && rit->second.rfind("bytes=", 0) == 0) {
    std::string v = rit->second.substr(6);
    size_t dash = v.find('-');
    if (dash != std::string::npos) {
      std::string a = v.substr(0, dash);
      std::string b = v.substr(dash + 1);
      if (a.empty() && !b.empty()) {
        uint64_t suffix = strtoull(b.c_str(), nullptr, 10);
        start = suffix >= size ? 0 : size - suffix;
        end = size - 1;
        have_range = true;
      } else if (!a.empty()) {
        start = strtoull(a.c_str(), nullptr, 10);
        end = b.empty() ? size - 1 : strtoull(b.c_str(), nullptr, 10);
        have_range = true;
      }
    }
    if (have_range) {
      if (start >= size || end < start) {
        char cr[128];
        snprintf(cr, sizeof(cr), "Content-Range: bytes */%llu\r\n", static_cast<unsigned long long>(size));
        reply_raw(fd, 416, "Range Not Satisfiable", "application/json", "{}", 2, cr);
        close(file_fd);
        return true;
      }
      if (end >= size) end = size - 1;
      code = 206;
      reason = "Partial Content";
    } else {
      have_range = false;
    }
  }
  uint64_t length = have_range ? end - start + 1 : size;
  char extra[256] = "Accept-Ranges: bytes\r\n";
  if (have_range) {
    char cr[160];
    snprintf(cr, sizeof(cr), "Content-Range: bytes %llu-%llu/%llu\r\n",
             static_cast<unsigned long long>(start), static_cast<unsigned long long>(end),
             static_cast<unsigned long long>(size));
    strncat(extra, cr, sizeof(extra) - strlen(extra) - 1);
  }
  char hdr[768];
  int hlen = snprintf(hdr, sizeof(hdr),
                      "HTTP/1.1 %d %s\r\n"
                      "Content-Type: application/octet-stream\r\n"
                      "Content-Length: %llu\r\n"
                      "Cache-Control: no-store\r\n"
                      "Connection: close\r\n"
                      "%s\r\n",
                      code, reason, static_cast<unsigned long long>(length), extra);
  bool ok = send_all(fd, hdr, static_cast<size_t>(hlen));
  if (ok && rq.method != "HEAD") {
    std::vector<uint8_t> buf(256 * 1024);
    uint64_t at = start;
    uint64_t left = length;
    while (ok && left > 0) {
      size_t want = static_cast<size_t>(std::min<uint64_t>(left, buf.size()));
      ssize_t n = pread(file_fd, buf.data(), want, static_cast<off_t>(at));
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) { ok = false; break; }
      ok = send_all(fd, buf.data(), static_cast<size_t>(n));
      at += static_cast<uint64_t>(n);
      left -= static_cast<uint64_t>(n);
    }
  }
  close(file_fd);
  return true;
}

void* handle_http_client(void* arg) {
  int fd = static_cast<int>(reinterpret_cast<intptr_t>(arg));
  @autoreleasepool {
    struct timeval tv{30, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct timeval sv{120, 0};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sv, sizeof(sv));

    HttpRequest rq;
    if (!parse_http_request(fd, &rq)) {
      reply_json(fd, 400, "Bad Request", @{@"ok": @NO, @"error": @"malformed request"});
      close(fd);
      return nullptr;
    }

    // Reject the simple cross-site form content types browsers can send without a
    // preflight.  They cannot read a loopback response, but a bare form POST could
    // otherwise replace the authorization or make the daemon fetch an arbitrary URL.
    const bool mutating = rq.method == "POST" && (rq.path == "/v1/fairplay/import" ||
        rq.path == "/v1/fairplay/erase" || rq.path == "/v1/fairplay/asset" ||
        rq.path == "/v1/fairplay/asset/remove");
    if (mutating) {
      std::string ct;
      auto cit = rq.headers.find("content-type");
      if (cit != rq.headers.end()) ct = lower_ascii(cit->second);
      const bool is_json = ct.rfind("application/json", 0) == 0;
      const bool is_octet = ct.rfind("application/octet-stream", 0) == 0;
      const bool allowed = rq.path == "/v1/fairplay/import" ? is_octet : is_json;
      if (!allowed) {
        reply_json(fd, 415, "Unsupported Media Type", @{@"ok": @NO,
            @"error": @"use application/octet-stream for import and application/json for other mutating requests"});
        close(fd);
        return nullptr;
      }
    }

    if (rq.method == "GET" && (rq.path == "/health" || rq.path == "/v1/fairplay/status")) {
      handle_status(fd);
    } else if (rq.method == "POST" && rq.path == "/v1/fairplay/import") {
      handle_import(fd, rq);
    } else if (rq.method == "POST" && rq.path == "/v1/fairplay/erase") {
      handle_erase(fd);
    } else if (rq.method == "POST" && rq.path == "/v1/fairplay/asset") {
      NSDictionary* body = parse_json_body(rq.body);
      NSString* url = body && [body[@"url"] isKindOfClass:[NSString class]] ? body[@"url"] : nil;
      if (!url.length) {
        reply_json(fd, 400, "Bad Request", @{@"ok": @NO, @"error": @"url is required"});
      } else if (!auth_info().available) {
        reply_json(fd, 409, "Conflict", @{@"ok": @NO, @"error": @"no FairPlay authorization imported"});
      } else {
        Job j;
        j.id = ensure_token();
        j.item_id = body[@"item_id"] ? parse_u64_obj(body[@"item_id"]) : 0;
        j.bundle_id = [body[@"bundle_id"] isKindOfClass:[NSString class]]
                           ? [body[@"bundle_id"] UTF8String]
                           : "";
        j.state = "running";
        j.created_ms = j.updated_ms = j.last_access_ms = now_ms();
        {
          std::lock_guard<std::mutex> lk(g_jobs_mu);
          g_jobs[j.id] = j;
        }
        std::vector<std::pair<std::string, std::string>> headers;
        id hdrs = body[@"headers"];
        if ([hdrs isKindOfClass:[NSDictionary class]]) {
          for (id key in (NSDictionary*)hdrs) {
            id val = ((NSDictionary*)hdrs)[key];
            if ([key isKindOfClass:[NSString class]] && [val isKindOfClass:[NSString class]])
              headers.emplace_back([key UTF8String], [val UTF8String]);
          }
        }
        std::thread(job_worker, j.id, std::string([url UTF8String]), headers, j.item_id,
                    j.bundle_id).detach();
        logf("QUEUE  id=%s item=%llu", j.id.c_str(),
             static_cast<unsigned long long>(j.item_id));
        reply_json(fd, 200, "OK", @{@"ok": @YES,
                                     @"id": [NSString stringWithUTF8String:j.id.c_str()],
                                     @"state": @"running"});
      }
    } else if (rq.method == "GET" && rq.path == "/v1/fairplay/asset/status") {
      std::string id = query_param(rq.query, "id");
      Job j;
      bool found = false;
      {
        std::lock_guard<std::mutex> lk(g_jobs_mu);
        auto it = g_jobs.find(id);
        if (it != g_jobs.end()) { j = it->second; j.last_access_ms = now_ms(); it->second.last_access_ms = j.last_access_ms; found = true; }
      }
      if (!found) reply_json(fd, 404, "Not Found", @{@"ok": @NO, @"error": @"unknown asset"});
      else reply_json(fd, 200, "OK", job_status_json(j));
    } else if (rq.method == "POST" && rq.path == "/v1/fairplay/asset/remove") {
      NSDictionary* body = parse_json_body(rq.body);
      NSString* id = body && [body[@"id"] isKindOfClass:[NSString class]] ? body[@"id"] : nil;
      bool gone = false;
      std::string p;
      if (id.length) {
        std::lock_guard<std::mutex> lk(g_jobs_mu);
        auto it = g_jobs.find([id UTF8String]);
        if (it != g_jobs.end()) { p = it->second.path; g_jobs.erase(it); gone = true; }
      }
      if (!p.empty()) unlink(p.c_str());
      reply_json(fd, 200, "OK", @{@"ok": @YES, @"removed": @(gone)});
    } else if (rq.method == "GET" || rq.method == "HEAD") {
      const std::string prefix = "/v1/fairplay/asset/";
      if (rq.path.rfind(prefix, 0) == 0) {
        std::string rest = rq.path.substr(prefix.size());
        if (rest.find('/') == std::string::npos && !rest.empty()) {
          if (!serve_job_file(fd, rest, rq)) {
            reply_json(fd, 404, "Not Found", @{@"ok": @NO, @"error": @"unknown asset"});
          }
        } else {
          reply_json(fd, 404, "Not Found", @{@"ok": @NO, @"error": @"not found"});
        }
      } else {
        reply_json(fd, 404, "Not Found", @{@"ok": @NO, @"error": @"not found"});
      }
    } else {
      reply_json(fd, 405, "Method Not Allowed", @{@"ok": @NO, @"error": @"method not allowed"});
    }
    close(fd);
  }
  return nullptr;
}

// ---------------------------------------------------------------------------
// CLI helpers and main
// ---------------------------------------------------------------------------

bool read_whole_file(const std::string& path, size_t max, std::vector<uint8_t>* out) {
  int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0 || st.st_size < 0 || static_cast<uint64_t>(st.st_size) > max) {
    close(fd);
    return false;
  }
  out->resize(static_cast<size_t>(st.st_size));
  size_t off = 0;
  while (off < out->size()) {
    ssize_t n = read(fd, out->data() + off, out->size() - off);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) { close(fd); return false; }
    off += static_cast<size_t>(n);
  }
  close(fd);
  return true;
}

void print_status() {
  AuthInfo a = auth_info();
  printf("available=%s authorization=%s authorization_file=%s credentials=%zu%s%s\n",
         a.available ? "yes" : "no", a.authorization_valid ? "yes" : "no",
         a.authorization_file ? "yes" : "no", a.credentials,
         a.authorization_error.empty() ? "" : " authorization_error=",
         a.authorization_error.empty() ? "" : a.authorization_error.c_str());
}

void usage(const char* argv0) {
  fprintf(stderr,
          "usage: %s [--port N] [--state-dir DIR] [--log]\n"
          "       %s [--state-dir DIR] import <file> [--replace]\n"
          "       %s [--state-dir DIR] status\n"
          "       %s [--state-dir DIR] erase\n"
          "       %s [--state-dir DIR] decrypt <input.ipa> <output.ipa> [--report FILE]\n",
          argv0, argv0, argv0, argv0, argv0);
}

}  // namespace

int main(int argc, char** argv) {
  @autoreleasepool {
    signal(SIGPIPE, SIG_IGN);
    std::vector<std::string> pos;
    bool replace = false;
    std::string report;
    for (int i = 1; i < argc; ++i) {
      if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
        g_port = static_cast<uint16_t>(atoi(argv[++i]));
      } else if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) {
        g_state_dir = argv[++i];
      } else if (strcmp(argv[i], "--replace") == 0) {
        replace = true;
      } else if (strcmp(argv[i], "--report") == 0 && i + 1 < argc) {
        report = argv[++i];
      } else if (strcmp(argv[i], "--log") == 0) {
        g_log_stderr = true;
      } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
        usage(argv[0]);
        return 0;
      } else {
        pos.push_back(argv[i]);
      }
    }
    g_log_stderr = g_log_stderr || pos.size() > 0;
    log_open();
    logf("START  idroid-fairplayd v%s pid=%d state=%s port=%u", IDROID_PKG_VERSION, getpid(),
         g_state_dir.c_str(), g_port);
    if (!prepare_fairplay_dirs()) {
      logf("FATAL  cannot prepare %s", fairplay_dir().c_str());
      log_close();
      return 1;
    }
    size_t stale = clear_work_files();
    if (stale) logf("CLEAN  removed %zu stale work file(s)", stale);

    if (pos.empty()) {
      int srv = socket(AF_INET, SOCK_STREAM, 0);
      if (srv < 0) { logf("FATAL  socket errno=%d", errno); return 1; }
      int one = 1;
      setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
      struct sockaddr_in sin{};
      sin.sin_family = AF_INET;
      sin.sin_port = htons(g_port);
      sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      if (bind(srv, reinterpret_cast<struct sockaddr*>(&sin), sizeof(sin)) != 0 ||
          listen(srv, 32) != 0) {
        logf("FATAL  bind/listen 127.0.0.1:%u errno=%d", g_port, errno);
        close(srv);
        return 1;
      }
      logf("READY  listening on http://127.0.0.1:%u", g_port);
      std::thread([] {
        for (;;) {
          if (g_stop.load()) return;
          usleep(30000000);
          cleanup_jobs(false);
        }
      }).detach();
      while (!g_stop.load()) {
        int cfd = accept(srv, nullptr, nullptr);
        if (cfd < 0) {
          if (errno == EINTR) continue;
          usleep(50000);
          continue;
        }
        pthread_t th;
        if (pthread_create(&th, nullptr, handle_http_client,
                           reinterpret_cast<void*>(static_cast<intptr_t>(cfd))) == 0) {
          pthread_detach(th);
        } else {
          close(cfd);
        }
      }
      close(srv);
    } else if (pos[0] == "status") {
      print_status();
    } else if (pos[0] == "import") {
      if (pos.size() < 2) { usage(argv[0]); log_close(); return 2; }
      std::vector<uint8_t> bytes;
      if (!read_whole_file(pos[1], kMaxImportBytes, &bytes)) {
        fprintf(stderr, "cannot read %s or file is too large\n", pos[1].c_str());
        log_close();
        return 1;
      }
      std::string err;
      bool ok;
      if (bytes.size() == 16) ok = import_credential_bytes(bytes, &err);
      else ok = import_authorization_bytes(bytes, replace, &err);
      memset(bytes.data(), 0, bytes.size());
      if (!ok) {
        fprintf(stderr, "import failed: %s\n", err.c_str());
        logf("IMPORT failed bytes=%zu", bytes.size());
        log_close();
        return 1;
      }
      printf("imported %s\n", bytes.size() == 16 ? "iphone credential" : "authorization");
      logf("IMPORT ok bytes=%zu", bytes.size());
    } else if (pos[0] == "erase") {
      size_t removed = erase_authorization();
      {
        std::lock_guard<std::mutex> lk(g_jobs_mu);
        g_jobs.clear();
      }
      clear_work_files();
      printf("removed %zu authorization file(s)\n", removed);
    } else if (pos[0] == "decrypt") {
      if (pos.size() < 3) { usage(argv[0]); log_close(); return 2; }
      std::string err;
      ipa::fairplay::IpaDecryptResult result{};
      bool passthrough = false;
      std::optional<std::string> rep;
      if (!report.empty()) rep = report;
      bool ok = decrypt_once(pos[1], pos[2], rep, &result, &err, &passthrough);
      if (!ok) {
        if (passthrough) {
          fprintf(stderr, "IPA has no encrypted Mach-O images; nothing to decrypt\n");
          log_close();
          return 2;
        }
        fprintf(stderr, "decrypt failed: %s\n", err.c_str());
        logf("CLI    decrypt failed: %s", err.c_str());
        log_close();
        return 1;
      }
      printf("decrypted images=%zu pages=%zu plaintext_verified=%s sha256=%s\n",
             result.encrypted_images, result.decrypted_pages,
             result.plaintext_verified ? "yes" : "no", result.output_sha256.c_str());
      logf("CLI    decrypt ok images=%zu pages=%zu plaintext_verified=%d",
           result.encrypted_images, result.decrypted_pages, result.plaintext_verified ? 1 : 0);
    } else {
      usage(argv[0]);
      log_close();
      return 2;
    }
    log_close();
    return 0;
  }
}
