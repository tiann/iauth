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

#include "daemon_setup.h"
#include "local_request_guard.h"

#import <Foundation/Foundation.h>

#include <arpa/inet.h>
#include <algorithm>
#include <cctype>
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
#include <functional>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <pthread.h>
#include <set>
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include "core/bytes.h"
#include "core/crypto.h"
#include "core/error.h"
#include "core/fmt.h"
#include "core/fs.h"
#include "core/plist.h"
#include "core/strings.h"
#include "core/zip.h"
#include "fairplay/fairplay_api.h"
#include "fairplay/fairplay_authorization.h"
#include "fairplay/fairplay_credential.h"

#ifndef IDROID_PKG_VERSION
#define IDROID_PKG_VERSION "0.6.0"
#endif

@interface IDroidFairPlayDownloadDelegate : NSObject <NSURLSessionTaskDelegate>
@property (nonatomic, assign) BOOL blockedRedirect;
@end

namespace {

constexpr uint16_t kDefaultPort = 6968;
constexpr off_t kLogMaxBytes = 512 * 1024;
constexpr size_t kMaxImportBytes = 16u << 20;
constexpr size_t kMaxHttpBodyBytes = 16u << 20;
constexpr size_t kMaxSinfCount = 64;
constexpr size_t kMaxSingleSinfBytes = 1u << 20;
constexpr size_t kMaxTotalSinfBytes = 4u << 20;
constexpr size_t kMaxRunningJobs = 4;
constexpr int kJobTtlSeconds = 30 * 60;
constexpr int kVerifiedTtlSeconds = 15 * 60;

const char* default_state_dir() {
  static const char* const path = idroid_jbpath("/var/db/idroid-auth");
  return path;
}

const char* log_path() {
  static const char* const path = idroid_jbpath("/tmp/fairplayd.log");
  return path;
}

const char* log_backup_path() {
  static const char* const path = idroid_jbpath("/tmp/fairplayd.log.1");
  return path;
}

std::string g_state_dir = default_state_dir();
uint16_t g_port = kDefaultPort;
bool g_allow_insecure_url = false;
std::atomic<bool> g_stop{false};
std::atomic<bool> g_log_stderr{false};

std::mutex g_log_mu;
std::mutex g_auth_mu;
std::mutex g_decrypt_mu;
FILE* g_log_fp = nullptr;

void handle_signal(int) { g_stop.store(true); }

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
  if (stat(log_path(), &st) == 0 && st.st_size >= kLogMaxBytes) {
    rename(log_path(), log_backup_path());
  }
  g_log_fp = fopen(log_path(), "a");
  if (g_log_fp) chmod(log_path(), 0644);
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
  std::lock_guard<std::mutex> auth_lk(g_auth_mu);
  if (!ensure_state_dir(g_state_dir) || !ensure_private_dir(fairplay_dir())) {
    if (error) *error = "cannot prepare authorization directory";
    return false;
  }
  std::string staged = path_join(fairplay_dir(), ".import." + ensure_token() + ".fpauth");
  unlink(staged.c_str());
  int fd = open(staged.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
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
  std::lock_guard<std::mutex> auth_lk(g_auth_mu);
  if (!ensure_state_dir(g_state_dir) || !ensure_private_dir(fairplay_dir())) {
    if (error) *error = "cannot prepare authorization directory";
    return false;
  }
  try {
    ipa::fairplay::credential_import_saved(g_state_dir, ipa::BytesView(bytes.data(), bytes.size()));
    return true;
  } catch (const std::exception& e) {
    if (error) *error = e.what();
    return false;
  }
}

size_t erase_authorization() {
  std::lock_guard<std::mutex> auth_lk(g_auth_mu);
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
  uint64_t source_received = 0;  // of the encrypted IPA, while it downloads
  uint64_t source_total = 0;     // 0 until known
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
};

std::map<std::string, Job> g_jobs;
std::mutex g_jobs_mu;
std::map<std::string, int64_t> g_verified_binaries;  // sha256_hex -> expire_ms
std::mutex g_verified_mu;

void prune_verified_binaries_locked(int64_t now) {
  for (auto it = g_verified_binaries.begin(); it != g_verified_binaries.end();) {
    if (it->second <= now) it = g_verified_binaries.erase(it);
    else ++it;
  }
}

void clear_verified_binaries() {
  std::lock_guard<std::mutex> lk(g_verified_mu);
  g_verified_binaries.clear();
}

bool is_verified_binary_sha256(const std::string& sha256) {
  if (sha256.size() != 64) return false;
  for (char c : sha256) {
    bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    if (!hex) return false;
  }
  int64_t now = now_ms();
  std::lock_guard<std::mutex> lk(g_verified_mu);
  prune_verified_binaries_locked(now);
  auto it = g_verified_binaries.find(sha256);
  return it != g_verified_binaries.end() && it->second > now;
}

bool is_macho_magic4(const uint8_t b[4]) {
  uint32_t le = ipa::le32(b);
  uint32_t be = ipa::be32(b);
  return le == 0xfeedfaceu || le == 0xfeedfacfu ||
         be == 0xcafebabeu || be == 0xcafebabfu ||
         be == 0xbebafecau || be == 0xbfbafecau;
}

// Record SHA-256 digests of every Mach-O executable inside a decrypted IPA so
// installd's MICodeSigningVerifier hook can accept only binaries just decrypted
// by idroid-fairplayd (without weakening verification for unrelated apps).
size_t register_verified_machos_from_ipa(const std::string& ipa_path) {
  std::vector<std::string> hashes;
  try {
    ipa::zip::Archive archive = ipa::zip::Archive::open_file(ipa_path);
    std::vector<uint8_t> buf(64 * 1024);
    for (size_t i = 0; i < archive.size(); ++i) {
      const ipa::zip::Entry& e = archive.entry(i);
      if (e.is_dir() || e.size < 4) continue;
      if (!e.name.starts_with("Payload/")) continue;
      auto reader = archive.open(i);
      uint8_t head[4];
      size_t got = 0;
      while (got < 4) {
        size_t n = reader->read(head + got, 4 - got);
        if (n == 0) break;
        got += n;
      }
      if (got < 4 || !is_macho_magic4(head)) continue;
      ipa::crypto::Sha256 sha;
      sha.update(head, 4);
      for (;;) {
        size_t n = reader->read(buf.data(), buf.size());
        if (n == 0) break;
        sha.update(buf.data(), n);
      }
      auto digest = sha.finish();
      hashes.push_back(hex_lower(digest.data(), digest.size()));
    }
  } catch (...) {
    return 0;
  }
  if (hashes.empty()) return 0;
  int64_t now = now_ms();
  int64_t exp = now + int64_t(kVerifiedTtlSeconds) * 1000;
  std::lock_guard<std::mutex> lk(g_verified_mu);
  prune_verified_binaries_locked(now);
  for (const auto& h : hashes) g_verified_binaries[h] = exp;
  return hashes.size();
}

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
  d[@"source_received"] = @(j.source_received);
  d[@"source_total"] = @(j.source_total);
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

bool job_is_active(const std::string& id) {
  std::lock_guard<std::mutex> lk(g_jobs_mu);
  return g_jobs.find(id) != g_jobs.end();
}

bool update_job_if_active(const std::string& id, const Job& value) {
  std::lock_guard<std::mutex> lk(g_jobs_mu);
  auto it = g_jobs.find(id);
  if (it == g_jobs.end()) return false;
  int64_t prev_access = it->second.last_access_ms;
  it->second = value;
  if (prev_access > it->second.last_access_ms) it->second.last_access_ms = prev_access;
  return true;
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
  {
    std::lock_guard<std::mutex> lk(g_verified_mu);
    prune_verified_binaries_locked(now);
  }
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

bool is_ip_literal_or_local_host(NSString* host) {
  if (!host.length) return true;
  NSString* low = host.lowercaseString;
  if ([low isEqualToString:@"localhost"] || [low hasSuffix:@".localhost"] ||
      [low hasSuffix:@".local"] || [low hasSuffix:@".internal"]) {
    return true;
  }
  const char* c = low.UTF8String;
  if (!c) return true;
  if (strchr(c, ':') != nullptr || c[0] == '[') return true;
  struct in_addr v4{};
  if (inet_aton(c, &v4) != 0) return true;
  return false;
}

bool is_apple_cdn_host(NSString* host) {
  if (!host.length) return false;
  NSString* low = host.lowercaseString;
  return [low hasSuffix:@".apple.com"] || [low hasSuffix:@".mzstatic.com"] ||
         [low hasSuffix:@".cdn-apple.com"];
}

bool is_allowed_download_url(NSURL* url, bool is_redirect) {
  if (!url) return false;
  NSString* scheme = url.scheme.lowercaseString;
  NSString* host = url.host.lowercaseString;
  if (!scheme.length || !host.length) return false;
  if (g_allow_insecure_url) {
    return [scheme isEqualToString:@"http"] || [scheme isEqualToString:@"https"];
  }
  if (![scheme isEqualToString:@"https"]) return false;
  if (is_ip_literal_or_local_host(host)) return false;
  if (!is_redirect && !is_apple_cdn_host(host)) return false;
  return true;
}

bool move_file_private(const char* src, const std::string& dst, std::string* error) {
  unlink(dst.c_str());
  if (rename(src, dst.c_str()) == 0) {
    chmod(dst.c_str(), 0600);
    return true;
  }
  if (errno != EXDEV) {
    if (error) *error = "cannot save download (errno " + std::to_string(errno) + ")";
    return false;
  }
  int in_fd = open(src, O_RDONLY | O_CLOEXEC);
  if (in_fd < 0) {
    if (error) *error = "cannot read temporary download (errno " + std::to_string(errno) + ")";
    return false;
  }
  int out_fd = open(dst.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (out_fd < 0) {
    int e = errno;
    close(in_fd);
    if (error) *error = "cannot create destination download (errno " + std::to_string(e) + ")";
    return false;
  }
  std::vector<uint8_t> buf(256 * 1024);
  bool ok = true;
  int last_err = 0;
  for (;;) {
    ssize_t r = read(in_fd, buf.data(), buf.size());
    if (r < 0 && errno == EINTR) continue;
    if (r < 0) { ok = false; last_err = errno; break; }
    if (r == 0) break;
    size_t off = 0;
    while (off < static_cast<size_t>(r)) {
      ssize_t w = write(out_fd, buf.data() + off, static_cast<size_t>(r) - off);
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) { ok = false; last_err = errno; break; }
      off += static_cast<size_t>(w);
    }
    if (!ok) break;
  }
  if (ok && fchmod(out_fd, 0600) != 0) { ok = false; last_err = errno; }
  close(in_fd);
  close(out_fd);
  if (!ok) {
    unlink(dst.c_str());
    if (error) *error = "cannot copy download across filesystems (errno " + std::to_string(last_err) + ")";
    return false;
  }
  unlink(src);
  return true;
}

bool is_retryable_download_failure(NSError* err, long status, bool blocked_redirect) {
  if (blocked_redirect) return false;
  if (err) {
    if (![err.domain isEqualToString:NSURLErrorDomain]) return false;
    switch (err.code) {
      case NSURLErrorTimedOut:
      case NSURLErrorCannotFindHost:
      case NSURLErrorCannotConnectToHost:
      case NSURLErrorNetworkConnectionLost:
      case NSURLErrorDNSLookupFailed:
      case NSURLErrorNotConnectedToInternet:
      case NSURLErrorSecureConnectionFailed:
      case NSURLErrorCannotLoadFromNetwork:
        return true;
      default:
        return false;
    }
  }
  return status == 408 || status == 429 || (status >= 500 && status <= 599);
}

// What a cancelled download had fetched. appstored has no pause of its own for a running task: it
// cancels the task, and starts a new one when the user resumes. Kept by the file's address without
// the query, for as long as below, and the latest ones only, since each holds its data on disk.
constexpr int64_t kPartialTtlMs = 60LL * 60LL * 1000LL;
constexpr size_t kMaxPartials = 3;
struct Partial {
  NSData* resume_data = nil;
  int64_t saved_ms = 0;
};
std::map<std::string, Partial> g_partials;
std::mutex g_partials_mu;

std::string partial_key(NSURL* url) {
  return std::string(url.host.UTF8String ?: "") + (url.path.UTF8String ?: "");
}

// The fetched part is a file of its own, which the data names. Nothing removes it unless it is used.
void discard_partial(NSData* resume_data) {
  static const char kPrefix[] = "CFNetworkDownload_";
  const char* p = static_cast<const char*>(resume_data.bytes);
  const char* end = p + resume_data.length;
  const char* at = resume_data.length > 0 ? std::search(p, end, kPrefix, kPrefix + sizeof(kPrefix) - 1) : end;
  if (at == end) return;
  std::string name;
  while (at != end && name.size() < 64 &&
         (isalnum(static_cast<unsigned char>(*at)) || *at == '_' || *at == '.')) {
    name += *at++;
  }
  const size_t suffix = name.find(".tmp");
  if (suffix == std::string::npos) return;
  name.resize(suffix + 4);
  unlink(path_join(NSTemporaryDirectory().fileSystemRepresentation, name).c_str());
}

void prune_partials(size_t keep) {
  std::vector<NSData*> drop;
  {
    std::lock_guard<std::mutex> lk(g_partials_mu);
    const int64_t now = now_ms();
    for (auto it = g_partials.begin(); it != g_partials.end();) {
      if (now - it->second.saved_ms > kPartialTtlMs) {
        drop.push_back(it->second.resume_data);
        it = g_partials.erase(it);
      } else {
        ++it;
      }
    }
    while (g_partials.size() > keep) {
      auto oldest = std::min_element(g_partials.begin(), g_partials.end(), [](const auto& a, const auto& b) {
        return a.second.saved_ms < b.second.saved_ms;
      });
      drop.push_back(oldest->second.resume_data);
      g_partials.erase(oldest);
    }
  }
  for (NSData* d : drop) discard_partial(d);
}

void save_partial(const std::string& key, NSData* resume_data) {
  if (resume_data.length == 0) return;
  NSData* old = nil;
  {
    std::lock_guard<std::mutex> lk(g_partials_mu);
    Partial& p = g_partials[key];
    old = p.resume_data;
    p.resume_data = resume_data;
    p.saved_ms = now_ms();
  }
  discard_partial(old);
  prune_partials(kMaxPartials);
}

NSData* take_partial(const std::string& key) {
  prune_partials(kMaxPartials);
  std::lock_guard<std::mutex> lk(g_partials_mu);
  auto it = g_partials.find(key);
  if (it == g_partials.end()) return nil;
  NSData* d = it->second.resume_data;
  g_partials.erase(it);
  return d;
}

bool download_to_file(const std::string& url_text,
                      const std::vector<std::pair<std::string, std::string>>& headers,
                      const std::string& destination,
                      const std::function<void(uint64_t received, uint64_t total)>& on_progress,
                      const std::function<bool()>& is_cancelled,
                      std::string* error) {
  @autoreleasepool {
    NSString* url_string = [NSString stringWithUTF8String:url_text.c_str()];
    NSURL* url = url_string.length ? [NSURL URLWithString:url_string] : nil;
    if (!is_allowed_download_url(url, false)) {
      if (error) *error = "disallowed source URL";
      return false;
    }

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

    constexpr int kMaxAttempts = 4;
    const int64_t deadline = now_ms() + 3600LL * 1000LL;
    const std::string key = partial_key(url);
    NSData* resume_data = take_partial(key);
    if (resume_data) logf("RESUME download continues where it was paused");
    std::string last_error;

    for (int attempt = 1; attempt <= kMaxAttempts; ++attempt) {
      if (is_cancelled && is_cancelled()) {
        save_partial(key, resume_data);
        if (error) *error = "cancelled";
        return false;
      }
      if (now_ms() >= deadline) {
        if (error) *error = "download timed out";
        return false;
      }

      NSURLSessionConfiguration* config = [NSURLSessionConfiguration ephemeralSessionConfiguration];
      config.timeoutIntervalForRequest = 120.0;
      config.timeoutIntervalForResource = 3600.0;
      config.HTTPShouldSetCookies = NO;
      config.HTTPCookieAcceptPolicy = NSHTTPCookieAcceptPolicyNever;
      config.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
      IDroidFairPlayDownloadDelegate* delegate = [[IDroidFairPlayDownloadDelegate alloc] init];
      NSURLSession* session = [NSURLSession sessionWithConfiguration:config delegate:delegate delegateQueue:nil];

      const bool using_resume = (resume_data.length > 0);
      NSData* attempt_resume = resume_data;
      resume_data = nil;
      const std::string dest_copy = destination;
      auto aborted = std::make_shared<std::atomic<bool>>(false);

      __block std::string local_error;
      __block long status = 0;
      __block bool is_http = false;
      __block bool moved = false;
      __block bool retryable = false;
      __block NSData* next_resume = nil;
      dispatch_semaphore_t sem = dispatch_semaphore_create(0);

      void (^completion)(NSURL*, NSURLResponse*, NSError*) =
          ^(NSURL* location, NSURLResponse* response, NSError* err) {
            @autoreleasepool {
              if (aborted->load(std::memory_order_acquire)) {
                dispatch_semaphore_signal(sem);
                return;
              }
              if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
                is_http = true;
                status = [(NSHTTPURLResponse*)response statusCode];
              }
              if (delegate.blockedRedirect) {
                local_error = "disallowed redirect URL";
              } else if (err) {
                const char* dom = err.domain.UTF8String ?: "NSError";
                local_error = std::string("download error ") + dom + ":" +
                              std::to_string(static_cast<long>(err.code));
                retryable = is_retryable_download_failure(err, status, false);
                id rd = err.userInfo[NSURLSessionDownloadTaskResumeData];
                if ([rd isKindOfClass:[NSData class]] && [(NSData*)rd length] > 0) {
                  next_resume = (NSData*)rd;
                }
              } else if (!is_http) {
                local_error = "non-HTTP download response";
                retryable = true;
              } else if (status != 200 && !(using_resume && status == 206)) {
                local_error = "download HTTP " + std::to_string(status);
                retryable = is_retryable_download_failure(nil, status, false) ||
                            (using_resume && status >= 400);  // e.g. its address expired: start over
              } else if (!location) {
                local_error = "download produced no file";
                retryable = true;
              } else {
                std::string move_err;
                if (!move_file_private(location.fileSystemRepresentation, dest_copy, &move_err)) {
                  local_error = move_err;
                } else {
                  moved = true;
                }
              }
              dispatch_semaphore_signal(sem);
            }
          };

      NSURLSessionDownloadTask* task = using_resume
          ? [session downloadTaskWithResumeData:attempt_resume completionHandler:completion]
          : [session downloadTaskWithRequest:request completionHandler:completion];
      [task resume];

      bool finished = false;
      bool cancelled = false;
      while (!finished && now_ms() < deadline) {
        if (is_cancelled && is_cancelled()) {
          cancelled = true;
          break;
        }
        finished = dispatch_semaphore_wait(
                       sem, dispatch_time(DISPATCH_TIME_NOW, 500 * int64_t(NSEC_PER_MSEC))) == 0;
        const int64_t received = task.countOfBytesReceived;
        const int64_t total = task.countOfBytesExpectedToReceive;  // negative when unknown
        if (received > 0 && total > 0)
          on_progress(static_cast<uint64_t>(received), static_cast<uint64_t>(total));
      }
      if (cancelled) {
        aborted->store(true, std::memory_order_release);
        __block NSData* partial = nil;
        dispatch_semaphore_t saved = dispatch_semaphore_create(0);
        [task cancelByProducingResumeData:^(NSData* data) {
          partial = data;
          dispatch_semaphore_signal(saved);
        }];
        if (dispatch_semaphore_wait(saved, dispatch_time(DISPATCH_TIME_NOW, 5 * int64_t(NSEC_PER_SEC))) == 0) {
          logf("PAUSE  download cancelled after %lld bytes, kept=%d",
               static_cast<long long>(task.countOfBytesReceived), partial.length > 0 ? 1 : 0);
          save_partial(key, partial);
        }
        [session invalidateAndCancel];
        if (error) *error = "cancelled";
        return false;
      }
      if (!finished) {
        aborted->store(true, std::memory_order_release);
        [task cancel];
        [session invalidateAndCancel];
        if (error) *error = "download timed out";
        return false;
      }
      [session finishTasksAndInvalidate];

      if (local_error.empty() && moved) return true;
      last_error = local_error.empty() ? "download did not finish" : local_error;
      if (!retryable || attempt >= kMaxAttempts || now_ms() >= deadline) {
        if (error) *error = last_error;
        return false;
      }
      resume_data = next_resume;
      const int backoff_ms = 2000 * (1 << (attempt - 1));  // 2s, 4s, 8s
      logf("RETRY  download attempt=%d/%d err=\"%s\" resume=%d wait=%dms",
           attempt + 1, kMaxAttempts, last_error.c_str(), resume_data.length > 0 ? 1 : 0, backoff_ms);
      const int64_t wake_at = std::min(deadline, now_ms() + backoff_ms);
      while (now_ms() < wake_at) {
        if (is_cancelled && is_cancelled()) {
          save_partial(key, resume_data);
          if (error) *error = "cancelled";
          return false;
        }
        usleep(200000);
      }
    }
    if (error) *error = last_error.empty() ? "download did not finish" : last_error;
    return false;
  }
}

bool is_safe_relative_ipa_path(const std::string& rel) {
  if (rel.empty() || rel.front() == '/' || rel.find('\\') != std::string::npos ||
      rel.find('\0') != std::string::npos) {
    return false;
  }
  for (const auto& part : ipa::str::split(rel, '/')) {
    if (part.empty() || part == "." || part == "..") return false;
  }
  return true;
}

// Raw App Store CDN IPAs do not embed buyer-specific SC_Info/*.sinf entries; Apple
// delivers SINF out of band in the buyProduct / DownloadDispatch plist.  When the
// caller provides store SINF bytes and the IPA does not already carry those entries,
// repackage with raw_copy() + SINF entries before invoking iOSStore's FairPlay engine.
bool inject_sinfs_if_needed(const std::string& source, const std::string& patched,
                            const std::vector<ipa::Bytes>& sinfs, bool* used_patched,
                            std::string* error) {
  if (used_patched) *used_patched = false;
  if (sinfs.empty()) return true;
  try {
    ipa::zip::Archive archive = ipa::zip::Archive::open_file(source);
    std::optional<std::string> bundle;
    std::optional<size_t> info_index;
    std::optional<size_t> manifest_index;
    std::set<std::string> nonempty_entries;
    for (size_t i = 0; i < archive.size(); ++i) {
      const ipa::zip::Entry& e = archive.entry(i);
      std::string name = ipa::str::utf8_lossy(e.name);
      auto parts = ipa::str::split(name, '/');
      if (parts.size() == 3 && parts[0] == "Payload" && parts[1].ends_with(".app") &&
          parts[1].size() > 4 && parts[2] == "Info.plist" && !info_index) {
        bundle = parts[1];
        info_index = i;
      }
      if (e.size > 0) nonempty_entries.insert(name);
    }
    if (!bundle || !info_index) return true;

    const std::string manifest_path = "Payload/" + *bundle + "/SC_Info/Manifest.plist";
    for (size_t i = 0; i < archive.size(); ++i) {
      if (ipa::str::utf8_lossy(archive.entry(i).name) == manifest_path) {
        manifest_index = i;
        break;
      }
    }

    std::vector<std::string> target_paths;
    if (manifest_index) {
      ipa::Bytes mbytes = archive.read(*manifest_index, 4 * 1024 * 1024);
      ipa::Plist manifest = ipa::Plist::parse(mbytes);
      const ipa::Plist* sp = manifest.get("SinfPaths");
      const ipa::Plist::Array* arr = sp ? sp->as_array() : nullptr;
      if (arr && !arr->empty()) {
        for (const ipa::Plist& v : *arr) {
          const std::string* rel = v.as_string();
          if (!rel || !is_safe_relative_ipa_path(*rel)) {
            if (error) *error = "invalid IPA SINF manifest path";
            return false;
          }
          target_paths.push_back("Payload/" + *bundle + "/" + *rel);
        }
      }
    }
    if (target_paths.empty()) {
      ipa::Bytes ibytes = archive.read(*info_index, 4 * 1024 * 1024);
      ipa::Plist info = ipa::Plist::parse(ibytes);
      const ipa::Plist* exec = info.get("CFBundleExecutable");
      const std::string* name = exec ? exec->as_string() : nullptr;
      if (!name || !is_safe_relative_ipa_path(*name) || name->find('/') != std::string::npos) {
        return true;
      }
      target_paths.push_back("Payload/" + *bundle + "/SC_Info/" + *name + ".sinf");
    }

    bool all_present = true;
    for (const auto& p : target_paths) {
      if (!nonempty_entries.contains(p)) {
        all_present = false;
        break;
      }
    }
    if (all_present) return true;

    if (sinfs.size() < target_paths.size()) {
      if (error) *error = "store SINF count does not match IPA Manifest.plist SinfPaths";
      return false;
    }

    std::map<std::string, const ipa::Bytes*> replacements;
    for (size_t i = 0; i < target_paths.size(); ++i) {
      if (!nonempty_entries.contains(target_paths[i])) {
        replacements.emplace(target_paths[i], &sinfs[i]);
      }
    }
    if (replacements.empty()) return true;

    unlink(patched.c_str());
    {
      ipa::fs::File out_file = ipa::fs::File::create(patched, 0600);
      ipa::zip::Writer writer(out_file);
      for (size_t i = 0; i < archive.size(); ++i) {
        std::string name = ipa::str::utf8_lossy(archive.entry(i).name);
        if (replacements.contains(name)) continue;
        writer.raw_copy(archive, i);
      }
      ipa::zip::FileOptions opts;
      opts.method = ipa::zip::kDeflated;
      opts.unix_mode = 0644;
      for (const auto& [path, bytes] : replacements) {
        writer.start_file(path, opts);
        writer.write(*bytes);
      }
      writer.finish();
      out_file.sync();
    }
    chmod(patched.c_str(), 0600);
    if (used_patched) *used_patched = true;
    return true;
  } catch (const ipa::Error& e) {
    unlink(patched.c_str());
    if (error) *error = e.full();
    return false;
  } catch (const std::exception& e) {
    unlink(patched.c_str());
    if (error) *error = e.what();
    return false;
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
                std::vector<std::pair<std::string, std::string>> headers,
                std::vector<ipa::Bytes> sinfs, uint64_t item_id,
                std::string bundle_id) {
  auto wipe_sinfs = [&] {
    for (auto& s : sinfs) ipa::secure_zero(s);
    sinfs.clear();
  };
  @autoreleasepool {
    std::string source = path_join(work_dir(), id + ".source.ipa");
    std::string patched = path_join(work_dir(), id + ".patched.ipa");
    std::string output = path_join(work_dir(), id + ".ipa");
    auto cleanup_temp = [&] {
      unlink(source.c_str());
      unlink(patched.c_str());
    };
    cleanup_temp();
    unlink(output.c_str());

    Job job;
    {
      std::lock_guard<std::mutex> lk(g_jobs_mu);
      auto it = g_jobs.find(id);
      if (it == g_jobs.end()) { wipe_sinfs(); return; }
      job = it->second;
    }
    int64_t started = now_ms();

    std::string err;
    auto on_progress = [&](uint64_t received, uint64_t total) {
      job.source_received = received;
      job.source_total = total;
      update_job_if_active(id, job);
    };
    auto is_cancelled = [&]() { return !job_is_active(id); };
    bool downloaded = download_to_file(url_text, headers, source, on_progress, is_cancelled, &err);
    if (!job_is_active(id)) {
      cleanup_temp();
      unlink(output.c_str());
      wipe_sinfs();
      return;
    }
    if (!downloaded) {
      job.state = "failed";
      job.error = "download: " + err;
      job.updated_ms = job.last_access_ms = now_ms();
      update_job_if_active(id, job);
      logf("FAIL   id=%s item=%llu bundle=%s download: %s", id.c_str(),
           static_cast<unsigned long long>(item_id), bundle_id.c_str(), err.c_str());
      cleanup_temp();
      wipe_sinfs();
      return;
    }
    struct stat source_st{};
    if (stat(source.c_str(), &source_st) != 0 || source_st.st_size <= 0) {
      job.state = "failed";
      job.error = "downloaded IPA is empty";
      job.updated_ms = job.last_access_ms = now_ms();
      update_job_if_active(id, job);
      cleanup_temp();
      wipe_sinfs();
      return;
    }
    logf("DL     id=%s item=%llu bundle=%s bytes=%lld sinfs=%zu", id.c_str(),
         static_cast<unsigned long long>(item_id), bundle_id.c_str(),
         static_cast<long long>(source_st.st_size), sinfs.size());

    // Serialize heavy SINF-injection + FairPlay decryption to keep peak RAM/disk bounded.
    ipa::fairplay::IpaDecryptResult result{};
    bool passthrough = false;
    bool ok = false;
    {
      std::lock_guard<std::mutex> dec_lk(g_decrypt_mu);
      if (!job_is_active(id)) {
        cleanup_temp();
        unlink(output.c_str());
        wipe_sinfs();
        return;
      }
      bool used_patched = false;
      err.clear();
      if (!inject_sinfs_if_needed(source, patched, sinfs, &used_patched, &err)) {
        job.state = "failed";
        job.error = err.empty() ? "SINF injection failed" : ("sinf: " + err);
        job.updated_ms = job.last_access_ms = now_ms();
        update_job_if_active(id, job);
        logf("FAIL   id=%s item=%llu bundle=%s %s", id.c_str(),
             static_cast<unsigned long long>(item_id), bundle_id.c_str(), job.error.c_str());
        cleanup_temp();
        unlink(output.c_str());
        wipe_sinfs();
        return;
      }
      wipe_sinfs();
      if (!job_is_active(id)) {
        cleanup_temp();
        unlink(output.c_str());
        return;
      }
      const std::string& decrypt_input = used_patched ? patched : source;
      err.clear();
      ok = decrypt_once(decrypt_input, output, std::nullopt, &result, &err, &passthrough);
      if (used_patched) unlink(patched.c_str());
    }

    if (!job_is_active(id)) {
      cleanup_temp();
      unlink(output.c_str());
      return;
    }

    struct stat output_st{};
    if (!ok && passthrough) {
      // The IPA carries no encrypted Mach-O image: serve the untouched download.
      unlink(output.c_str());
      if (rename(source.c_str(), output.c_str()) != 0) {
        job.state = "failed";
        job.error = std::string("passthrough rename failed: ") + strerror(errno);
        job.updated_ms = job.last_access_ms = now_ms();
        update_job_if_active(id, job);
        cleanup_temp();
        return;
      }
      chmod(output.c_str(), 0600);
      job.passthrough = true;
      job.plaintext_verified = false;
      job.encrypted_images = 0;
      job.decrypted_pages = 0;
      job.sha256 = hash_file_sha256(output);
    } else if (!ok) {
      job.state = "failed";
      job.error = err.empty() ? "decryption failed" : err;
      job.updated_ms = job.last_access_ms = now_ms();
      update_job_if_active(id, job);
      logf("FAIL   id=%s item=%llu bundle=%s decrypt: %s", id.c_str(),
           static_cast<unsigned long long>(item_id), bundle_id.c_str(), job.error.c_str());
      cleanup_temp();
      unlink(output.c_str());
      return;
    } else {
      chmod(output.c_str(), 0600);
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
      update_job_if_active(id, job);
      unlink(output.c_str());
      return;
    }
    size_t verified_hashes = 0;
    if (!job.passthrough) {
      verified_hashes = register_verified_machos_from_ipa(output);
    }
    job.path = output;
    job.size = static_cast<uint64_t>(output_st.st_size);
    job.state = "ready";
    job.error.clear();
    job.updated_ms = job.last_access_ms = now_ms();
    if (!update_job_if_active(id, job)) {
      cleanup_temp();
      unlink(output.c_str());
      return;
    }
    logf("READY  id=%s item=%llu bundle=%s bytes=%llu images=%llu pages=%llu plaintext_verified=%d passthrough=%d verified_hashes=%zu ms=%lld",
         id.c_str(), static_cast<unsigned long long>(item_id), bundle_id.c_str(),
         static_cast<unsigned long long>(job.size),
         static_cast<unsigned long long>(job.encrypted_images),
         static_cast<unsigned long long>(job.decrypted_pages),
         job.plaintext_verified ? 1 : 0, job.passthrough ? 1 : 0,
         verified_hashes, static_cast<long long>(now_ms() - started));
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
  bool from_local_client = false;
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
        out->from_local_client = idroid::is_local_client_request(hdrs);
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
            std::string val = std::string(ipa::str::trim(h.substr(colon + 1)));
            if (key == "transfer-encoding") return false;
            if (key == "content-length") {
              if (!ipa::str::all_digits(val)) return false;
              auto parsed = ipa::str::parse_u64(val);
              if (!parsed || *parsed > kMaxHttpBodyBytes) return false;
              content_length = static_cast<size_t>(*parsed);
            }
            out->headers[key] = val;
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
  ipa::secure_zero(buf);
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

void handle_import(int fd, HttpRequest& rq) {
  bool replace = query_param(rq.query, "replace") == "1";
  std::string err;
  bool ok = false;
  const char* kind = "authorization";
  const size_t body_size = rq.body.size();
  if (body_size == 16) {
    kind = "credential";
    ok = import_credential_bytes(rq.body, &err);
  } else {
    ok = import_authorization_bytes(rq.body, replace, &err);
  }
  ipa::secure_zero(rq.body);
  if (!ok) {
    reply_json(fd, 400, "Bad Request", @{@"ok": @NO,
                                          @"error": [NSString stringWithUTF8String:err.c_str()]});
    logf("IMPORT failed kind=%s bytes=%zu", kind, body_size);
    return;
  }
  logf("IMPORT ok kind=%s bytes=%zu", kind, body_size);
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
  clear_verified_binaries();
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
    if (size == 0) {
      char cr[128];
      snprintf(cr, sizeof(cr), "Content-Range: bytes */0\r\n");
      reply_raw(fd, 416, "Range Not Satisfiable", "application/json", "{}", 2, cr);
      close(file_fd);
      return true;
    }
    std::string v = std::string(ipa::str::trim(rit->second.substr(6)));
    if (v.find(',') == std::string::npos) {
      size_t dash = v.find('-');
      if (dash != std::string::npos) {
        std::string a = v.substr(0, dash);
        std::string b = v.substr(dash + 1);
        if (a.empty() && !b.empty() && ipa::str::all_digits(b)) {
          auto suffix = ipa::str::parse_u64(b);
          if (suffix) {
            start = *suffix >= size ? 0 : size - *suffix;
            end = size - 1;
            have_range = true;
          }
        } else if (!a.empty() && ipa::str::all_digits(a) &&
                   (b.empty() || ipa::str::all_digits(b))) {
          auto sa = ipa::str::parse_u64(a);
          auto sb = b.empty() ? std::optional<uint64_t>(size - 1) : ipa::str::parse_u64(b);
          if (sa && sb) {
            start = *sa;
            end = *sb;
            have_range = true;
          }
        }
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
  {
    std::lock_guard<std::mutex> lk(g_jobs_mu);
    auto it = g_jobs.find(id);
    if (it != g_jobs.end()) it->second.last_access_ms = now_ms();
  }
  return true;
}

bool parse_sinf_payload(NSDictionary* body, std::vector<ipa::Bytes>* out, std::string* error) {
  out->clear();
  if (!body) return true;
  NSMutableArray<NSString*>* encoded = [NSMutableArray array];
  id sinfs_obj = body[@"sinfs"];
  if (sinfs_obj && sinfs_obj != [NSNull null]) {
    if (![sinfs_obj isKindOfClass:[NSArray class]]) {
      if (error) *error = "sinfs must be an array of base64 strings";
      return false;
    }
    for (id item in (NSArray*)sinfs_obj) {
      if (![item isKindOfClass:[NSString class]] || [(NSString*)item length] == 0) {
        if (error) *error = "sinfs entries must be non-empty base64 strings";
        return false;
      }
      [encoded addObject:(NSString*)item];
    }
  } else {
    id sinf_obj = body[@"sinf"];
    if (sinf_obj && sinf_obj != [NSNull null]) {
      if (![sinf_obj isKindOfClass:[NSString class]] || [(NSString*)sinf_obj length] == 0) {
        if (error) *error = "sinf must be a non-empty base64 string";
        return false;
      }
      [encoded addObject:(NSString*)sinf_obj];
    }
  }
  if (encoded.count > kMaxSinfCount) {
    if (error) *error = "too many sinf entries";
    return false;
  }
  size_t total = 0;
  for (NSString* b64 in encoded) {
    NSData* raw = [[NSData alloc] initWithBase64EncodedString:b64 options:0];
    if (!raw.length || raw.length > kMaxSingleSinfBytes) {
      for (auto& s : *out) ipa::secure_zero(s);
      out->clear();
      if (error) *error = "invalid sinf base64 payload";
      return false;
    }
    total += raw.length;
    if (total > kMaxTotalSinfBytes) {
      for (auto& s : *out) ipa::secure_zero(s);
      out->clear();
      if (error) *error = "total sinf payload too large";
      return false;
    }
    const uint8_t* ptr = static_cast<const uint8_t*>(raw.bytes);
    out->emplace_back(ptr, ptr + raw.length);
  }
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

    if (!rq.from_local_client) {
      ipa::secure_zero(rq.body);
      reply_json(fd, 403, "Forbidden", @{@"ok": @NO, @"error": @"forbidden"});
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
        ipa::secure_zero(rq.body);
        reply_json(fd, 415, "Unsupported Media Type", @{@"ok": @NO,
            @"error": @"use application/octet-stream for import and application/json for other mutating requests"});
        close(fd);
        return nullptr;
      }
    }

    if (rq.method == "GET" && (rq.path == "/health" || rq.path == "/v1/fairplay/status")) {
      handle_status(fd);
    } else if (rq.method == "GET" && rq.path == "/v1/fairplay/verified") {
      std::string sha = lower_ascii(query_param(rq.query, "sha256"));
      bool verified = is_verified_binary_sha256(sha);
      reply_json(fd, 200, "OK", @{@"ok": @YES, @"verified": @(verified)});
    } else if (rq.method == "POST" && rq.path == "/v1/fairplay/import") {
      handle_import(fd, rq);
    } else if (rq.method == "POST" && rq.path == "/v1/fairplay/erase") {
      handle_erase(fd);
    } else if (rq.method == "POST" && rq.path == "/v1/fairplay/asset") {
      NSDictionary* body = parse_json_body(rq.body);
      ipa::secure_zero(rq.body);
      NSString* url = body && [body[@"url"] isKindOfClass:[NSString class]] ? body[@"url"] : nil;
      NSURL* parsed_url = url.length ? [NSURL URLWithString:url] : nil;
      std::vector<ipa::Bytes> sinfs;
      std::string sinf_err;
      if (!url.length) {
        reply_json(fd, 400, "Bad Request", @{@"ok": @NO, @"error": @"url is required"});
      } else if (!is_allowed_download_url(parsed_url, false)) {
        reply_json(fd, 400, "Bad Request", @{@"ok": @NO, @"error": @"disallowed source URL"});
      } else if (!parse_sinf_payload(body, &sinfs, &sinf_err)) {
        reply_json(fd, 400, "Bad Request", @{@"ok": @NO,
                                             @"error": [NSString stringWithUTF8String:sinf_err.c_str()]});
      } else if (!auth_info().available) {
        for (auto& s : sinfs) ipa::secure_zero(s);
        reply_json(fd, 409, "Conflict", @{@"ok": @NO, @"error": @"no FairPlay authorization imported"});
      } else {
        cleanup_jobs(false);
        size_t running = 0;
        {
          std::lock_guard<std::mutex> lk(g_jobs_mu);
          for (const auto& kv : g_jobs) {
            if (kv.second.state == "running") ++running;
          }
        }
        if (running >= kMaxRunningJobs) {
          for (auto& s : sinfs) ipa::secure_zero(s);
          reply_json(fd, 429, "Too Many Requests",
                     @{@"ok": @NO, @"error": @"too many concurrent FairPlay jobs"});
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
          size_t sinf_count = sinfs.size();
          std::thread(job_worker, j.id, std::string([url UTF8String]), std::move(headers),
                      std::move(sinfs), j.item_id, j.bundle_id).detach();
          logf("QUEUE  id=%s item=%llu sinfs=%zu", j.id.c_str(),
               static_cast<unsigned long long>(j.item_id), sinf_count);
          reply_json(fd, 200, "OK", @{@"ok": @YES,
                                       @"id": [NSString stringWithUTF8String:j.id.c_str()],
                                       @"state": @"running"});
        }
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
      std::string id_str;
      if (id.length) {
        id_str = [id UTF8String];
        std::lock_guard<std::mutex> lk(g_jobs_mu);
        auto it = g_jobs.find(id_str);
        if (it != g_jobs.end()) { p = it->second.path; g_jobs.erase(it); gone = true; }
      }
      if (!p.empty()) unlink(p.c_str());
      if (gone && !id_str.empty() && id_str.find('/') == std::string::npos) {
        unlink(path_join(work_dir(), id_str + ".source.ipa").c_str());
        unlink(path_join(work_dir(), id_str + ".patched.ipa").c_str());
        unlink(path_join(work_dir(), id_str + ".ipa").c_str());
      }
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
          "usage: %s [--port N] [--state-dir DIR] [--log] [--allow-insecure-url]\n"
          "       %s [--state-dir DIR] import <file> [--replace]\n"
          "       %s [--state-dir DIR] status\n"
          "       %s [--state-dir DIR] erase\n"
          "       %s [--state-dir DIR] decrypt <input.ipa> <output.ipa> [--report FILE]\n",
          argv0, argv0, argv0, argv0, argv0);
}

}  // namespace

@implementation IDroidFairPlayDownloadDelegate

- (void)URLSession:(NSURLSession*)session
                          task:(NSURLSessionTask*)task
    willPerformHTTPRedirection:(NSHTTPURLResponse*)response
                    newRequest:(NSURLRequest*)request
             completionHandler:(void (^)(NSURLRequest* _Nullable))completionHandler {
  (void)session;
  (void)task;
  (void)response;
  if (request.URL && is_allowed_download_url(request.URL, true)) {
    completionHandler(request);
  } else {
    self.blockedRedirect = YES;
    completionHandler(nil);
  }
}

@end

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
      } else if (strcmp(argv[i], "--allow-insecure-url") == 0) {
        g_allow_insecure_url = true;
      } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
        usage(argv[0]);
        return 0;
      } else {
        pos.push_back(argv[i]);
      }
    }

    // Keep CLI `status` strictly read-only so invoking it never touches a running daemon's work/.
    if (!pos.empty() && pos[0] == "status") {
      print_status();
      return 0;
    }

    g_log_stderr = g_log_stderr || !pos.empty();
    idroid_daemon_setup("fairplayd");
    log_open();

    if (pos.empty()) {
      struct sigaction sa{};
      sa.sa_handler = handle_signal;
      sigemptyset(&sa.sa_mask);
      sigaction(SIGTERM, &sa, nullptr);
      sigaction(SIGINT, &sa, nullptr);

      logf("START  idroid-fairplayd v%s pid=%d state=%s port=%u%s", IDROID_PKG_VERSION, getpid(),
           g_state_dir.c_str(), g_port, g_allow_insecure_url ? " allow_insecure_url=1" : "");
      if (!prepare_fairplay_dirs()) {
        logf("FATAL  cannot prepare %s", fairplay_dir().c_str());
        log_close();
        return 1;
      }
      size_t stale = clear_work_files();
      if (stale) logf("CLEAN  removed %zu stale work file(s)", stale);

      int srv = socket(AF_INET, SOCK_STREAM, 0);
      if (srv < 0) { logf("FATAL  socket errno=%d", errno); log_close(); return 1; }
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
        log_close();
        return 1;
      }
      logf("READY  listening on http://127.0.0.1:%u", g_port);
      std::thread([] {
        for (;;) {
          if (g_stop.load()) return;
          usleep(30000000);
          if (g_stop.load()) return;
          cleanup_jobs(false);
          prune_partials(kMaxPartials);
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
    } else if (pos[0] == "import") {
      if (pos.size() < 2) { usage(argv[0]); log_close(); return 2; }
      std::vector<uint8_t> bytes;
      if (!read_whole_file(pos[1], kMaxImportBytes, &bytes)) {
        fprintf(stderr, "cannot read %s or file is too large\n", pos[1].c_str());
        log_close();
        return 1;
      }
      std::string err;
      const size_t nbytes = bytes.size();
      bool ok;
      if (nbytes == 16) ok = import_credential_bytes(bytes, &err);
      else ok = import_authorization_bytes(bytes, replace, &err);
      ipa::secure_zero(bytes);
      if (!ok) {
        fprintf(stderr, "import failed: %s\n", err.c_str());
        logf("IMPORT failed bytes=%zu", nbytes);
        log_close();
        return 1;
      }
      printf("imported %s\n", nbytes == 16 ? "iphone credential" : "authorization");
      logf("IMPORT ok bytes=%zu", nbytes);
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
