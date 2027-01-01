// SPDX-License-Identifier: GPL-3.0-or-later
//
// Out-of-tree local Anisette (GSA + Store AMD) / KBSYNC / SAP-200 Mescal daemon
// for the iDroid package. Links MIT-licensed apple-auth/apple-auth v0.1.3 +
// MbedTLS 3.6.2 and uses native NSURLSession for HTTPS transport to Apple.

#include "daemon_setup.h"
#include "local_request_guard.h"

#import <CommonCrypto/CommonDigest.h>
#import <Foundation/Foundation.h>

#include <algorithm>
#include <apple_auth/core.hpp>
#include <apple_auth/store_core.hpp>

#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

@interface IDroidAnisetteNoRedirectDelegate : NSObject <NSURLSessionTaskDelegate>
@end

@implementation IDroidAnisetteNoRedirectDelegate
- (void)URLSession:(NSURLSession*)session
              task:(NSURLSessionTask*)task
willPerformHTTPRedirection:(NSHTTPURLResponse*)response
        newRequest:(NSURLRequest*)request
 completionHandler:(void (^)(NSURLRequest* _Nullable))completionHandler {
  (void)session;
  (void)task;
  (void)response;
  (void)request;
  if (completionHandler) completionHandler(nil);
}
@end

namespace {

#ifndef IDROID_PKG_VERSION
#define IDROID_PKG_VERSION "0.2.5"
#endif

constexpr uint16_t kDefaultPort = 6969;
constexpr long kLogMaxBytes = 512 * 1024;
constexpr const char* kProfileFilename = "adi.pb";
constexpr int kIdentitySchemaVersion = 2;

constexpr const char* kClientInfoGsa =
    "<MacBookPro13,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
constexpr const char* kProvUserAgent =
    "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0";
constexpr const char* kStoreProvUserAgent =
    "Configurator/2.17 (Macintosh; OS X 15.2; 24C101) AppleWebKit/0620.1.16.11.6";
constexpr const char* kStoreFinishUrl =
    "https://auth.itunes.apple.com/auth/v1/otp/1.5/finish";
constexpr const char* kStoreUserAgent =
    "MacAppStore/3.0 TestFlight/4.4.0 (Macintosh; OS X 13.1; 22C65) AppleWebKit/8614.3.7.1.5 AMS/1 (dt:1)";
constexpr const char* kConfiguratorUserAgent =
    "Configurator/2.21 (Macintosh; OS X 27.0.1; 26A434) AppleWebKit/0625.2.5.11.6";
constexpr const char* kConfiguratorClientApp = "me.majd.ipatool";
constexpr const char* kConfiguratorSapSetupUrl =
    "https://fpinit.itunes.apple.com/v1/signSapSetup/legacy";
constexpr const char* kConfiguratorSapCertUrl =
    "https://s.mzstatic.com/sap/setupCert.plist";
constexpr const char* kConfiguratorAuthFallback =
    "https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate/";
constexpr const char* kEntDownloadUrl =
    "https://downloaddispatch.itunes.apple.com/WebObjects/DownloadDispatch.woa/wa/ent/download";
constexpr const char* kRedownloadUrl =
    "https://downloaddispatch.itunes.apple.com/r/redownload";
constexpr const char* kDefaultRinfo = "17106176";

constexpr size_t kMaxProvSlots = 8;

const char* default_state_dir() {
  static const char* const path = idroid_jbpath("/var/db/idroid-auth");
  return path;
}

const char* log_path() {
  static const char* const path = idroid_jbpath("/tmp/anisetted.log");
  return path;
}

const char* log_backup_path() {
  static const char* const path = idroid_jbpath("/tmp/anisetted.log.1");
  return path;
}

std::mutex g_log_mu;
FILE* g_log_fp = nullptr;
bool g_log_stderr = false;
std::atomic<bool> g_stop{false};

void log_open() {
  std::lock_guard<std::mutex> lk(g_log_mu);
  if (!g_log_fp) {
    g_log_fp = fopen(log_path(), "a");
    if (g_log_fp) chmod(log_path(), 0644);
  }
}

void logf(const char* fmt, ...) {
  struct timeval tv{};
  gettimeofday(&tv, nullptr);
  struct tm tm_buf{};
  localtime_r(&tv.tv_sec, &tm_buf);

  char msg[2048];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(msg, sizeof(msg), fmt, ap);
  va_end(ap);

  char line[2176];
  snprintf(line, sizeof(line), "[%02d:%02d:%02d.%03d] %s\n",
           tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec,
           static_cast<int>(tv.tv_usec / 1000), msg);

  std::lock_guard<std::mutex> lk(g_log_mu);
  if (g_log_fp) {
    long pos = ftell(g_log_fp);
    if (pos >= kLogMaxBytes) {
      fclose(g_log_fp);
      rename(log_path(), log_backup_path());
      g_log_fp = fopen(log_path(), "a");
      if (g_log_fp) chmod(log_path(), 0644);
    }
  }
  if (g_log_fp) {
    fputs(line, g_log_fp);
    fflush(g_log_fp);
  }
  if (g_log_stderr || !g_log_fp) {
    fputs(line, stderr);
    fflush(stderr);
  }
}

std::string utc_iso8601(time_t t) {
  struct tm g{};
  gmtime_r(&t, &g);
  char buf[32];
  snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
           g.tm_year + 1900, g.tm_mon + 1, g.tm_mday,
           g.tm_hour, g.tm_min, g.tm_sec);
  return std::string(buf);
}

std::string to_hex(const uint8_t* data, size_t n, bool upper = false) {
  const char* lut = upper ? "0123456789ABCDEF" : "0123456789abcdef";
  std::string s;
  s.reserve(n * 2);
  for (size_t i = 0; i < n; ++i) {
    s.push_back(lut[data[i] >> 4]);
    s.push_back(lut[data[i] & 0xf]);
  }
  return s;
}

bool from_hex(const std::string& hex, std::vector<uint8_t>& out) {
  if (hex.size() % 2 != 0) return false;
  out.resize(hex.size() / 2);
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < out.size(); ++i) {
    int hi = nibble(hex[2 * i]);
    int lo = nibble(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

bool read_file_bytes(const std::string& path, std::vector<uint8_t>& out) {
  int fd = open(path.c_str(), O_RDONLY);
  if (fd < 0) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0 || st.st_size < 0 || st.st_size > (4 << 20)) {
    close(fd);
    return false;
  }
  out.resize(static_cast<size_t>(st.st_size));
  size_t off = 0;
  while (off < out.size()) {
    ssize_t r = read(fd, out.data() + off, out.size() - off);
    if (r <= 0) {
      close(fd);
      return false;
    }
    off += static_cast<size_t>(r);
  }
  close(fd);
  return true;
}

bool write_file_atomic(const std::string& path, const void* data, size_t len) {
  std::string tmp = path + ".tmp";
  int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) return false;
  const uint8_t* p = static_cast<const uint8_t*>(data);
  size_t rem = len;
  while (rem > 0) {
    ssize_t w = write(fd, p, rem);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) {
      close(fd);
      unlink(tmp.c_str());
      return false;
    }
    p += w;
    rem -= static_cast<size_t>(w);
  }
  fsync(fd);
  close(fd);
  return rename(tmp.c_str(), path.c_str()) == 0;
}

NSURLSession* shared_https_session() {
  static NSURLSession* s_sess = nil;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    NSURLSessionConfiguration* cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = 20.0;
    cfg.timeoutIntervalForResource = 30.0;
    cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    cfg.HTTPCookieAcceptPolicy = NSHTTPCookieAcceptPolicyNever;
    s_sess = [NSURLSession sessionWithConfiguration:cfg];
  });
  return s_sess;
}

NSData* sync_https_request(NSString* method, NSString* urlStr, NSDictionary<NSString*, NSString*>* headers,
                           NSData* body, long* out_status, std::string* out_err) {
  if (out_status) *out_status = 0;
  NSURL* url = [NSURL URLWithString:urlStr];
  if (!url) {
    if (out_err) *out_err = "invalid URL";
    return nil;
  }
  NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:url];
  req.HTTPMethod = method;
  req.HTTPBody = body;
  for (NSString* k in headers) {
    [req setValue:headers[k] forHTTPHeaderField:k];
  }

  __block NSData* respData = nil;
  __block long status = 0;
  __block NSError* reqErr = nil;
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);
  NSURLSessionDataTask* task = [shared_https_session()
      dataTaskWithRequest:req
        completionHandler:^(NSData* data, NSURLResponse* response, NSError* error) {
          if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
            status = static_cast<long>([(NSHTTPURLResponse*)response statusCode]);
          }
          respData = data;
          reqErr = error;
          dispatch_semaphore_signal(sem);
        }];
  [task resume];
  if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 25 * NSEC_PER_SEC)) != 0) {
    [task cancel];
    if (out_err) *out_err = "HTTPS timeout";
    return nil;
  }
  if (out_status) *out_status = status;
  if (reqErr) {
    if (out_err) *out_err = std::string([[reqErr localizedDescription] UTF8String] ?: "NSURLSession error");
    return nil;
  }
  return respData;
}

NSURLSession* shared_no_redirect_session() {
  static NSURLSession* s_sess = nil;
  static IDroidAnisetteNoRedirectDelegate* s_del = nil;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    NSURLSessionConfiguration* cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = 20.0;
    cfg.timeoutIntervalForResource = 30.0;
    cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    cfg.HTTPShouldSetCookies = NO;
    cfg.HTTPCookieAcceptPolicy = NSHTTPCookieAcceptPolicyNever;
    s_del = [[IDroidAnisetteNoRedirectDelegate alloc] init];
    s_sess = [NSURLSession sessionWithConfiguration:cfg delegate:s_del delegateQueue:nil];
  });
  return s_sess;
}

struct HttpResponseEx {
  long status = 0;
  NSData* body = nil;
  NSString* location = nil;
  NSString* storefront = nil;
  NSString* amd_action = nil;
  NSString* pod_hdr = nil;
  NSArray<NSHTTPCookie*>* set_cookies = nil;
  std::string error;
};

HttpResponseEx sync_https_request_ex(NSString* method, NSString* urlStr,
                                     NSDictionary<NSString*, NSString*>* headers,
                                     NSData* body, bool follow_redirects) {
  HttpResponseEx out;
  NSURL* url = [NSURL URLWithString:urlStr];
  if (!url) {
    out.error = "invalid URL";
    return out;
  }
  NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:url];
  req.HTTPMethod = method;
  req.HTTPBody = body;
  for (NSString* k in headers) {
    [req setValue:headers[k] forHTTPHeaderField:k];
  }

  __block HttpResponseEx res;
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);
  NSURLSession* sess = follow_redirects ? shared_https_session() : shared_no_redirect_session();
  NSURLSessionDataTask* task = [sess
      dataTaskWithRequest:req
        completionHandler:^(NSData* data, NSURLResponse* response, NSError* error) {
          if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
            NSHTTPURLResponse* hr = (NSHTTPURLResponse*)response;
            res.status = static_cast<long>(hr.statusCode);
            res.location = [hr valueForHTTPHeaderField:@"Location"];
            res.storefront = [hr valueForHTTPHeaderField:@"x-set-apple-store-front"];
            res.amd_action = [hr valueForHTTPHeaderField:@"X-Apple-AMD-Action"];
            res.pod_hdr = [hr valueForHTTPHeaderField:@"pod"];
            if (hr.URL && hr.allHeaderFields.count > 0) {
              res.set_cookies = [NSHTTPCookie cookiesWithResponseHeaderFields:hr.allHeaderFields
                                                                       forURL:hr.URL];
            }
          }
          res.body = data;
          if (error) {
            res.error = std::string([[error localizedDescription] UTF8String] ?: "NSURLSession error");
          }
          dispatch_semaphore_signal(sem);
        }];
  [task resume];
  if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 25 * NSEC_PER_SEC)) != 0) {
    [task cancel];
    out.error = "HTTPS timeout";
    return out;
  }
  return res;
}

bool is_apple_store_host(NSString* host) {
  if (![host isKindOfClass:[NSString class]] || host.length == 0) return false;
  NSString* low = host.lowercaseString;
  return [low isEqualToString:@"apple.com"] || [low hasSuffix:@".apple.com"] ||
         [low hasSuffix:@".mzstatic.com"] || [low hasSuffix:@".cdn-apple.com"];
}

bool is_all_digits(const std::string& s) {
  if (s.empty()) return false;
  for (char c : s) if (c < '0' || c > '9') return false;
  return true;
}

std::string extract_pod_from_host(const std::string& host) {
  std::string low = host;
  for (char& c : low) if (c >= 'A' && c <= 'Z') c += ('a' - 'A');
  const std::string suffix = "-buy.itunes.apple.com";
  if (low.size() > 1 + suffix.size() && low[0] == 'p' &&
      low.compare(low.size() - suffix.size(), suffix.size(), suffix) == 0) {
    std::string p = low.substr(1, low.size() - 1 - suffix.size());
    if (is_all_digits(p)) return p;
  }
  return "";
}

std::string country_code_for_storefront(const std::string& sf) {
  static const std::pair<const char*, const char*> kMap[] = {
      {"143441", "us"}, {"143442", "fr"}, {"143443", "de"}, {"143444", "gb"},
      {"143445", "at"}, {"143446", "be"}, {"143447", "fi"}, {"143448", "gr"},
      {"143449", "ie"}, {"143450", "it"}, {"143451", "lu"}, {"143452", "nl"},
      {"143453", "pt"}, {"143454", "es"}, {"143455", "ca"}, {"143456", "se"},
      {"143457", "no"}, {"143458", "dk"}, {"143459", "ch"}, {"143460", "au"},
      {"143461", "nz"}, {"143462", "jp"}, {"143463", "hk"}, {"143464", "sg"},
      {"143465", "cn"}, {"143466", "kr"}, {"143467", "in"}, {"143468", "mx"},
      {"143469", "ru"}, {"143470", "tw"}, {"143471", "vn"}, {"143472", "za"},
      {"143473", "my"}, {"143474", "ph"}, {"143475", "th"}, {"143476", "id"},
      {"143477", "pk"}, {"143478", "pl"}, {"143479", "sa"}, {"143480", "tr"},
      {"143481", "ae"}, {"143482", "hu"}, {"143483", "cl"}, {"143487", "ro"},
      {"143489", "cz"}, {"143491", "il"}, {"143492", "ua"}, {"143503", "br"},
      {"143505", "ar"}, {"143515", "mo"},
  };
  size_t dash = sf.find('-');
  std::string id = (dash == std::string::npos) ? sf : sf.substr(0, dash);
  for (const auto& kv : kMap) {
    if (id == kv.first) return kv.second;
  }
  return "cn";
}

std::string plist_scalar_str(id obj) {
  if ([obj isKindOfClass:[NSString class]]) return [(NSString*)obj UTF8String] ?: "";
  if ([obj isKindOfClass:[NSNumber class]]) return [[(NSNumber*)obj stringValue] UTF8String] ?: "";
  return "";
}

std::string format_cookie_map(const std::map<std::string, std::string>& jar) {
  std::string out;
  for (const auto& kv : jar) {
    if (kv.first.empty()) continue;
    if (!out.empty()) out += "; ";
    out += kv.first;
    out += "=";
    out += kv.second;
  }
  return out;
}

void merge_cookies_into_map(std::map<std::string, std::string>& jar, NSArray<NSHTTPCookie*>* cks) {
  for (NSHTTPCookie* c in cks) {
    if (!c.name.length || !c.name.UTF8String) continue;
    std::string k = c.name.UTF8String;
    std::string v = c.value.UTF8String ?: "";
    if (c.expiresDate && [c.expiresDate timeIntervalSinceNow] < 0) {
      jar.erase(k);
    } else {
      jar[k] = v;
    }
  }
}

struct ConfiguratorSession {
  std::string dsid;
  std::string password_token;
  std::string pod;
  std::string storefront;
  std::string guid;
  std::map<std::string, std::string> cookies;

  bool valid() const { return !dsid.empty() && !password_token.empty(); }
};

NSData* extract_binary_field(NSDictionary* dict, NSString* key) {
  id val = dict[key];
  if ([val isKindOfClass:[NSData class]]) return (NSData*)val;
  if ([val isKindOfClass:[NSString class]]) {
    return [[NSData alloc] initWithBase64EncodedString:(NSString*)val
                                               options:NSDataBase64DecodingIgnoreUnknownCharacters];
  }
  return nil;
}

NSDictionary* parse_plist_dict(NSData* data, std::string* err) {
  if (!data || data.length == 0) {
    if (err) *err = "empty plist body";
    return nil;
  }
  NSError* perr = nil;
  id obj = [NSPropertyListSerialization propertyListWithData:data
                                                     options:NSPropertyListImmutable
                                                      format:NULL
                                                       error:&perr];
  if (![obj isKindOfClass:[NSDictionary class]]) {
    if (err) *err = perr ? std::string([[perr localizedDescription] UTF8String] ?: "plist error") : "not a dict";
    return nil;
  }
  return (NSDictionary*)obj;
}

NSData* encode_xml_plist(NSDictionary* dict) {
  return [NSPropertyListSerialization dataWithPropertyList:dict
                                                    format:NSPropertyListXMLFormat_v1_0
                                                   options:0
                                                     error:nil];
}

struct StoreProvSlot {
  bool active = false;
  bool is_store_amd = true;
  uint64_t dsid = 0;
  uint32_t session_id = 0;
  time_t created_at = 0;
  std::unique_ptr<apple_auth::ProvisioningSession> ps;
};

class AuthState {
 public:
  explicit AuthState(std::string dir) : state_dir_(std::move(dir)) {}

  bool init() {
    mkdir(state_dir_.c_str(), 0755);
    chmod(state_dir_.c_str(), 0755);
    std::lock_guard<std::mutex> lk(mu_);
    load_or_create_identity_locked();
    load_profiles_locked();
    load_configurator_session_locked();
    return true;
  }

  NSDictionary* get_gsa_anisette(bool force_reprovision, std::string* err_out) {
    if (force_reprovision) {
      std::lock_guard<std::mutex> lk(mu_);
      gsa_profile_.reset();
      unlink(gsa_profile_path().c_str());
    }
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (gsa_profile_) return gsa_anisette_locked(err_out);
    }
    // Provisioning talks to Apple for up to a minute. It runs under prov_mu_ and not under mu_, so
    // every other request is still answered; a second caller waits here and then finds the profile
    // the first one installed instead of starting another round.
    {
      std::lock_guard<std::mutex> prov(prov_mu_);
      {
        std::lock_guard<std::mutex> lk(mu_);
        if (gsa_profile_) return gsa_anisette_locked(err_out);
      }
      if (!provision_gsa(err_out)) return nil;
    }
    std::lock_guard<std::mutex> lk(mu_);
    return gsa_anisette_locked(err_out);
  }

  // Caller holds mu_.
  NSDictionary* gsa_anisette_locked(std::string* err_out) {
    if (!gsa_profile_) {  // erased while this call was provisioning
      if (err_out) *err_out = "GSA profile cleared";
      return nil;
    }
    time_t now = time(nullptr);
    std::string otp;
    std::string mid;
    try {
      otp = gsa_profile_->otp_header(apple_auth::time_counter(static_cast<int64_t>(now)));
      mid = gsa_profile_->machine_id_header();
    } catch (const std::exception& e) {
      if (err_out) *err_out = e.what();
      return nil;
    }
    ++gsa_hits_;
    if (gsa_hits_ <= 10 || (gsa_hits_ % 25) == 0) {
      logf("GSA    served OTP #%llu (rinfo=%s mid=%zu otp=%zu)",
           static_cast<unsigned long long>(gsa_hits_), routing_info_.c_str(),
           mid.size(), otp.size());
    }
    std::string ctime = utc_iso8601(now);
    std::string rinfo = routing_info_.empty() ? kDefaultRinfo : routing_info_;
    uint64_t rinfo_num = strtoull(rinfo.c_str(), nullptr, 10);

    return @{
      @"ok": @YES,
      @"X-Apple-I-MD": [NSString stringWithUTF8String:otp.c_str()],
      @"X-Apple-I-MD-M": [NSString stringWithUTF8String:mid.c_str()],
      @"X-Apple-I-MD-RINFO": [NSString stringWithUTF8String:rinfo.c_str()],
      @"X-Apple-I-MD-LU": [NSString stringWithUTF8String:local_user_hash_.c_str()],
      @"X-Apple-I-SRL-NO": [NSString stringWithUTF8String:serial_number_.c_str()],
      @"X-Apple-I-Client-Time": [NSString stringWithUTF8String:ctime.c_str()],
      @"X-Apple-I-TimeZone": @"UTC",
      @"X-Apple-Locale": @"en_US",
      // Dedicated GSA-only identity fields so non-GSA callers (AppStore/appstored) keep native iOS headers
      @"X-Idroid-GSA-Client-Info": [NSString stringWithUTF8String:kClientInfoGsa],
      @"X-Idroid-GSA-Device-Id": [NSString stringWithUTF8String:device_id_.c_str()],
      @"mid": [NSString stringWithUTF8String:mid.c_str()],
      @"otp": [NSString stringWithUTF8String:otp.c_str()],
      @"routing": @(rinfo_num),
    };
  }

  bool erase_gsa() {
    std::lock_guard<std::mutex> lk(mu_);
    gsa_profile_.reset();
    routing_info_.clear();
    unlink(gsa_profile_path().c_str());
    save_identity_locked();
    logf("ERASE  GSA profile cleared");
    return true;
  }

  NSDictionary* get_store_amd(bool force_reprovision, std::string* err_out) {
    if (force_reprovision) {
      std::lock_guard<std::mutex> lk(mu_);
      store_profile_.reset();
      unlink(store_profile_path().c_str());
    }
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (store_profile_) return store_amd_locked(err_out);
    }
    {
      std::lock_guard<std::mutex> prov(prov_mu_);
      {
        std::lock_guard<std::mutex> lk(mu_);
        if (store_profile_) return store_amd_locked(err_out);
      }
      if (!provision_store(err_out)) return nil;
    }
    std::lock_guard<std::mutex> lk(mu_);
    return store_amd_locked(err_out);
  }

  // Caller holds mu_.
  NSDictionary* store_amd_locked(std::string* err_out) {
    if (!store_profile_) {  // erased while this call was provisioning
      if (err_out) *err_out = "Store profile cleared";
      return nil;
    }
    time_t now = time(nullptr);
    std::string otp;
    std::string mid;
    try {
      otp = store_profile_->otp_header(apple_auth::time_counter(static_cast<int64_t>(now)));
      mid = store_profile_->machine_id_header();
    } catch (const std::exception& e) {
      if (err_out) *err_out = e.what();
      return nil;
    }
    ++store_hits_;
    if (store_hits_ <= 10 || (store_hits_ % 25) == 0) {
      logf("STORE  served AMD #%llu (mid=%zu otp=%zu)",
           static_cast<unsigned long long>(store_hits_), mid.size(), otp.size());
    }
    std::string rinfo = routing_info_.empty() ? kDefaultRinfo : routing_info_;
    return @{
      @"ok": @YES,
      @"X-Apple-AMD": [NSString stringWithUTF8String:otp.c_str()],
      @"X-Apple-AMD-M": [NSString stringWithUTF8String:mid.c_str()],
      @"X-Apple-AMD-RINFO": [NSString stringWithUTF8String:rinfo.c_str()],
    };
  }

  void erase_store_amd() {
    std::lock_guard<std::mutex> lk(mu_);
    store_profile_.reset();
    unlink(store_profile_path().c_str());
    for (auto& s : store_prov_slots_) {
      if (s.active && s.is_store_amd) {
        s.active = false;
        s.session_id = 0;
        s.dsid = 0;
        s.ps.reset();
      }
    }
    logf("ERASE  Store AMD profile cleared");
  }

  NSDictionary* get_md_headers(uint64_t dsid, int* http_status, std::string* err_out) {
    if (dsid == 0 || dsid == UINT64_MAX || dsid == (UINT64_MAX - 1)) {
      *http_status = 400;
      if (err_out) *err_out = "invalid dsid";
      return nil;
    }
    std::lock_guard<std::mutex> lk(mu_);
    apple_auth::Profile* p = load_md_profile_locked(dsid);
    if (!p) {
      *http_status = 404;
      return nil;
    }
    try {
      time_t now = time(nullptr);
      std::string otp = p->otp_header(apple_auth::time_counter(static_cast<int64_t>(now)));
      std::string mid = p->machine_id_header();
      ++md_hits_;
      if (md_hits_ <= 10 || (md_hits_ % 25) == 0) {
        logf("MD     served OTP #%llu dsid=%llu (mid=%zu otp=%zu)",
             static_cast<unsigned long long>(md_hits_),
             static_cast<unsigned long long>(dsid), mid.size(), otp.size());
      }
      *http_status = 200;
      return @{
        @"ok": @YES,
        @"X-Apple-MD": [NSString stringWithUTF8String:otp.c_str()],
        @"X-Apple-MD-M": [NSString stringWithUTF8String:mid.c_str()],
      };
    } catch (const std::exception& e) {
      *http_status = 500;
      if (err_out) *err_out = e.what();
      return nil;
    }
  }

  void erase_md_profile(uint64_t dsid) {
    if (dsid == 0 || dsid == UINT64_MAX || dsid == (UINT64_MAX - 1)) return;
    std::lock_guard<std::mutex> lk(mu_);
    md_profiles_.erase(dsid);
    unlink(md_profile_path(dsid).c_str());
    for (auto& s : store_prov_slots_) {
      if (s.active && !s.is_store_amd && s.dsid == dsid) {
        s.active = false;
        s.session_id = 0;
        s.dsid = 0;
        s.ps.reset();
      }
    }
    logf("ERASE  MD profile cleared dsid=%llu", static_cast<unsigned long long>(dsid));
  }

  NSDictionary* start_prov(uint64_t dsid, bool is_store_amd, const std::vector<uint8_t>& body,
                           int* http_status, std::string* err_out) {
    if (!is_store_amd && (dsid == 0 || dsid == UINT64_MAX || dsid == (UINT64_MAX - 1))) {
      *http_status = 400;
      if (err_out) *err_out = "invalid dsid";
      return nil;
    }
    std::vector<uint8_t> spim;
    if (body.empty()) {
      *http_status = 400;
      if (err_out) *err_out = "empty spim";
      return nil;
    }
    if (body[0] == '{') {
      NSData* raw = [NSData dataWithBytes:body.data() length:body.size()];
      id obj = [NSJSONSerialization JSONObjectWithData:raw options:0 error:nil];
      NSString* b64 = [obj isKindOfClass:[NSDictionary class]] ? ((NSDictionary*)obj)[@"spim"] : nil;
      NSData* dec = [b64 isKindOfClass:[NSString class]]
          ? [[NSData alloc] initWithBase64EncodedString:b64 options:NSDataBase64DecodingIgnoreUnknownCharacters]
          : nil;
      if (!dec || dec.length == 0) {
        *http_status = 400;
        if (err_out) *err_out = "invalid spim json";
        return nil;
      }
      spim.assign(static_cast<const uint8_t*>(dec.bytes),
                  static_cast<const uint8_t*>(dec.bytes) + dec.length);
    } else {
      spim = body;
    }
    if (spim.size() < 64 || spim.size() > 4096) {
      *http_status = 400;
      if (err_out) *err_out = "invalid spim size";
      return nil;
    }

    uint64_t eff_dsid = is_store_amd ? UINT64_MAX : dsid;
    std::lock_guard<std::mutex> lk(mu_);
    time_t now = time(nullptr);
    try {
      auto ps = std::make_unique<apple_auth::ProvisioningSession>(
          apple_auth::ByteView(spim.data(), spim.size()),
          hw_, static_cast<uint32_t>(now), eff_dsid);
      std::string cpim_b64 = apple_auth::base64(ps->request());
      size_t slot = 0;
      time_t oldest = std::numeric_limits<time_t>::max();
      for (size_t i = 0; i < kMaxProvSlots; ++i) {
        if (!store_prov_slots_[i].active || (now - store_prov_slots_[i].created_at) > 300) {
          slot = i;
          break;
        }
        if (store_prov_slots_[i].created_at < oldest) {
          oldest = store_prov_slots_[i].created_at;
          slot = i;
        }
      }
      uint32_t sid = ++next_prov_sid_;
      if (sid == 0) sid = ++next_prov_sid_;
      store_prov_slots_[slot].active = true;
      store_prov_slots_[slot].is_store_amd = is_store_amd;
      store_prov_slots_[slot].dsid = eff_dsid;
      store_prov_slots_[slot].session_id = sid;
      store_prov_slots_[slot].created_at = now;
      store_prov_slots_[slot].ps = std::move(ps);
      *http_status = 200;
      logf("%s  /%s/start OK dsid=%llu sid=%u spim=%zu",
           is_store_amd ? "STORE" : "MD   ", is_store_amd ? "store" : "md",
           static_cast<unsigned long long>(eff_dsid), sid, spim.size());
      return @{
        @"session_id": @(sid),
        @"cpim": [NSString stringWithUTF8String:cpim_b64.c_str()],
      };
    } catch (const std::exception& e) {
      *http_status = 400;
      if (err_out) *err_out = e.what();
      logf("ERROR  /%s/start failed dsid=%llu: %s",
           is_store_amd ? "store" : "md",
           static_cast<unsigned long long>(eff_dsid), e.what());
      return nil;
    }
  }

  bool finish_prov(uint64_t dsid, bool is_store_amd, uint32_t sid,
                   const std::vector<uint8_t>& body, int* http_status, std::string* err_out) {
    if (!is_store_amd && (dsid == 0 || dsid == UINT64_MAX || dsid == (UINT64_MAX - 1))) {
      *http_status = 400;
      if (err_out) *err_out = "invalid dsid";
      return false;
    }
    NSData* raw = [NSData dataWithBytes:body.data() length:body.size()];
    id obj = [NSJSONSerialization JSONObjectWithData:raw options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) {
      *http_status = 400;
      if (err_out) *err_out = "invalid json";
      return false;
    }
    NSDictionary* dict = (NSDictionary*)obj;
    NSData* si = extract_binary_field(dict, @"settingInfo");
    NSData* tk = extract_binary_field(dict, @"transportKey");
    if (!si || si.length == 0 || !tk || tk.length != 16) {
      *http_status = 400;
      if (err_out) *err_out = "missing settingInfo/transportKey";
      return false;
    }
    apple_auth::Block tk_blk{};
    memcpy(tk_blk.data(), tk.bytes, 16);

    uint64_t eff_dsid = is_store_amd ? UINT64_MAX : dsid;
    std::lock_guard<std::mutex> lk(mu_);
    StoreProvSlot* found = nullptr;
    for (auto& s : store_prov_slots_) {
      if (s.active && s.session_id == sid && s.is_store_amd == is_store_amd &&
          s.dsid == eff_dsid && s.ps) {
        found = &s;
        break;
      }
    }
    if (!found) {
      *http_status = 404;
      if (err_out) *err_out = "session not found";
      return false;
    }
    try {
      auto prof = found->ps->finish(
          apple_auth::ByteView(static_cast<const uint8_t*>(si.bytes), si.length), tk_blk);
      auto blob = prof.export_file(hw_, kProfileFilename);
      if (is_store_amd) {
        write_file_atomic(store_profile_path(), blob.data(), blob.size());
        store_profile_ = std::make_unique<apple_auth::Profile>(std::move(prof));
      } else {
        write_file_atomic(md_profile_path(dsid), blob.data(), blob.size());
        md_profiles_[dsid] = std::make_unique<apple_auth::Profile>(std::move(prof));
      }
      found->active = false;
      found->session_id = 0;
      found->dsid = 0;
      found->ps.reset();
      *http_status = 200;
      logf("%s  /%s/finish OK dsid=%llu sid=%u blob=%zu",
           is_store_amd ? "STORE" : "MD   ", is_store_amd ? "store" : "md",
           static_cast<unsigned long long>(eff_dsid), sid, blob.size());
      return true;
    } catch (const std::exception& e) {
      found->active = false;
      found->session_id = 0;
      found->dsid = 0;
      found->ps.reset();
      *http_status = 500;
      if (err_out) *err_out = e.what();
      logf("ERROR  /%s/finish failed dsid=%llu: %s",
           is_store_amd ? "store" : "md",
           static_cast<unsigned long long>(eff_dsid), e.what());
      return false;
    }
  }

  NSDictionary* get_kbsync(uint64_t dsid, const std::string& hw_hex_opt, std::string* err_out) {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<uint8_t> hw_bytes;
    std::string used_guid = store_guid_;
    if (!hw_hex_opt.empty()) {
      std::vector<uint8_t> cand;
      if (from_hex(hw_hex_opt, cand) && (cand.size() == 6 || cand.size() == 20)) {
        hw_bytes = std::move(cand);
        used_guid = hw_hex_opt;
      }
    }
    if (hw_bytes.empty()) {
      from_hex(store_guid_, hw_bytes);
      if (hw_bytes.size() != 6) hw_bytes.assign(hw_.begin(), hw_.begin() + 6);
      used_guid = store_guid_;
    }
    try {
      auto pkt = apple_auth::generate_kbsync(dsid, apple_auth::ByteView(hw_bytes.data(), hw_bytes.size()));
      std::string b64 = apple_auth::base64(pkt);
      ++kbsync_hits_;
      logf("KBSYNC #%llu dsid=%llu bytes=%zu", static_cast<unsigned long long>(kbsync_hits_),
           static_cast<unsigned long long>(dsid), pkt.size());
      return @{
        @"ok": @YES,
        @"kbsync": [NSString stringWithUTF8String:b64.c_str()],
        @"bytes": @(pkt.size()),
        @"dsid": [NSString stringWithFormat:@"%llu", static_cast<unsigned long long>(dsid)],
        @"guid": [NSString stringWithUTF8String:used_guid.c_str()],
      };
    } catch (const std::exception& e) {
      if (err_out) *err_out = e.what();
      return nil;
    }
  }

  bool mescal_sign(const std::vector<uint8_t>& body, std::vector<uint8_t>& sig_out,
                  std::string* err_out) {
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (sap_ && sap_->ready()) return sap_sign_locked(body, sig_out, err_out);
    }
    {
      std::lock_guard<std::mutex> prov(prov_mu_);
      {
        std::lock_guard<std::mutex> lk(mu_);
        if (sap_ && sap_->ready()) return sap_sign_locked(body, sig_out, err_out);
      }
      if (!prepare_sap(err_out)) return false;
    }
    std::lock_guard<std::mutex> lk(mu_);
    return sap_sign_locked(body, sig_out, err_out);
  }

  // Caller holds mu_ and a ready SAP session.
  bool sap_sign_locked(const std::vector<uint8_t>& body, std::vector<uint8_t>& sig_out,
                       std::string* err_out) {
    try {
      auto sig = sap_->sign(apple_auth::ByteView(body.data(), body.size()));
      sig_out.assign(sig.begin(), sig.end());
      ++sap_hits_;
      if (sap_hits_ <= 10 || (sap_hits_ % 50) == 0) {
        logf("SAP    sign #%llu in=%zu -> sig=%zu",
             static_cast<unsigned long long>(sap_hits_), body.size(), sig_out.size());
      }
      return true;
    } catch (const std::exception& e) {
      sap_.reset();
      if (err_out) *err_out = e.what();
      return false;
    }
  }

  NSDictionary* configurator_status() {
    std::lock_guard<std::mutex> lk(mu_);
    bool ok = cfg_session_.valid();
    // Seconds since the sign-in; -1 without one, or if it was made before this daemon started.
    long long age = -1;
    if (ok && cfg_signed_in_at_ != std::chrono::steady_clock::time_point{}) {
      age = std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::steady_clock::now() - cfg_signed_in_at_).count();
    }
    return @{
      @"ok": @YES,
      @"authenticated": @(ok),
      @"authenticating": @(cfg_auth_running_.load() > 0),
      @"age": @(age),
      @"dsid": [NSString stringWithUTF8String:cfg_session_.dsid.c_str()],
      @"pod": [NSString stringWithUTF8String:cfg_session_.pod.c_str()],
      @"storefront": [NSString stringWithUTF8String:cfg_session_.storefront.c_str()],
      @"cookies": @(cfg_session_.cookies.size()),
      @"guid": [NSString stringWithUTF8String:store_guid_.c_str()],
      @"hits": @(cfg_hits_),
    };
  }

  // With `rejected_token`, only the session that token belongs to: a new one may have been saved since.
  void erase_configurator_session(const std::string& rejected_token = {}) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!rejected_token.empty() && cfg_session_.password_token != rejected_token) return;
    cfg_session_ = ConfiguratorSession{};
    cfg_signed_in_at_ = {};
    cfg_sap_.reset();
    unlink(configurator_session_path().c_str());
    logf("CFG    erased Configurator session");
  }

  // Authenticate a standalone Apple Configurator session via /WebObjects/MZFinance.woa/wa/authenticate/
  // using SapPlatform::macos (SAP-200 legacy) + Store AMD. Never logs PII/passwords/tokens.
  NSDictionary* configurator_auth(const std::vector<uint8_t>& body, int* status_out) {
    struct Running {
      std::atomic<int>& count;
      explicit Running(std::atomic<int>& c) : count(c) { ++count; }
      ~Running() { --count; }
    } running(cfg_auth_running_);
    if (status_out) *status_out = 500;
    NSData* raw = [NSData dataWithBytes:body.data() length:body.size()];
    id obj = [NSJSONSerialization JSONObjectWithData:raw options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) {
      if (status_out) *status_out = 400;
      return @{@"ok": @NO, @"error": @"invalid JSON body"};
    }
    NSDictionary* j = (NSDictionary*)obj;
    NSString* emailNs = [j[@"email"] isKindOfClass:[NSString class]] ? j[@"email"] : nil;
    NSString* passNs = [j[@"password"] isKindOfClass:[NSString class]] ? j[@"password"] : nil;
    NSString* codeNs = [j[@"code"] isKindOfClass:[NSString class]] ? j[@"code"] : @"";
    if (emailNs.length == 0 || passNs.length == 0) {
      if (status_out) *status_out = 400;
      return @{@"ok": @NO, @"error": @"missing email or password"};
    }

    std::string guid;
    {
      std::lock_guard<std::mutex> lk(mu_);
      guid = store_guid_;
    }

    // 1) Fetch Configurator URL bag
    NSString* bagUrl = [NSString stringWithFormat:@"https://init.itunes.apple.com/bag.xml?ix=6&guid=%s",
                        guid.c_str()];
    NSDictionary<NSString*, NSString*>* bagHdrs = @{
      @"User-Agent": [NSString stringWithUTF8String:kConfiguratorUserAgent],
      @"Accept": @"application/xml",
      @"Accept-Language": @"en",
      @"X-Apple-Client-Application": [NSString stringWithUTF8String:kConfiguratorClientApp],
    };
    HttpResponseEx bagResp = sync_https_request_ex(@"GET", bagUrl, bagHdrs, nil, false);
    NSString* authUrl = [NSString stringWithUTF8String:kConfiguratorAuthFallback];
    NSString* certUrl = [NSString stringWithUTF8String:kConfiguratorSapCertUrl];
    NSString* setupUrl = [NSString stringWithUTF8String:kConfiguratorSapSetupUrl];
    if (bagResp.status == 200 && bagResp.body.length > 0) {
      std::string perr;
      NSDictionary* bagDoc = parse_plist_dict(bagResp.body, &perr);
      NSDictionary* inner = [bagDoc[@"urlBag"] isKindOfClass:[NSDictionary class]] ? bagDoc[@"urlBag"] : bagDoc;
      if ([inner[@"authenticateAccount"] isKindOfClass:[NSString class]] &&
          [(NSString*)inner[@"authenticateAccount"] length] > 0) {
        NSString* ep = (NSString*)inner[@"authenticateAccount"];
        NSURL* epUrl = [NSURL URLWithString:ep];
        bool isNative = (epUrl.host && [epUrl.host caseInsensitiveCompare:@"auth.itunes.apple.com"] == NSOrderedSame);
        if (!isNative && ![ep hasSuffix:@"/"]) ep = [ep stringByAppendingString:@"/"];
        authUrl = ep;
      }
      if ([inner[@"sign-sap-setup-cert"] isKindOfClass:[NSString class]] &&
          [(NSString*)inner[@"sign-sap-setup-cert"] length] > 0) {
        certUrl = inner[@"sign-sap-setup-cert"];
      }
      if ([inner[@"sign-sap-setup"] isKindOfClass:[NSString class]] &&
          [(NSString*)inner[@"sign-sap-setup"] length] > 0) {
        setupUrl = inner[@"sign-sap-setup"];
      }
    }

    // 2) Prepare Configurator SAP-200 session
    std::string sapErr;
    if (!prepare_configurator_sap(certUrl, setupUrl, &sapErr)) {
      logf("CFG    SAP setup failed: %s", sapErr.c_str());
      if (status_out) *status_out = 503;
      return @{@"ok": @NO, @"error": [NSString stringWithUTF8String:sapErr.c_str()]};
    }

    // 3) Build authentication XML plist & sign with Configurator SAP-200
    NSString* combinedPass = (codeNs.length > 0) ? [passNs stringByAppendingString:codeNs] : passNs;
    NSDictionary* authPayload = @{
      @"attempt": (codeNs.length > 0) ? @"2" : @"1",
      @"appleId": emailNs,
      @"password": combinedPass,
      @"rmp": @"0",
      @"createSession": @YES,
      @"credentialSource": @0,
      @"deviceOffersCheck": @"true",
      @"isSilentAuthentication": @NO,
      @"passwordSettings": @{@"free": @"always", @"paid": @"always"},
      @"why": @"signIn",
      @"guid": [NSString stringWithUTF8String:guid.c_str()],
    };
    NSData* plistBody = encode_xml_plist(authPayload);
    if (!plistBody.length) {
      if (status_out) *status_out = 500;
      return @{@"ok": @NO, @"error": @"failed to encode auth plist"};
    }

    std::vector<uint8_t> sigBytes;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!cfg_sap_ || !cfg_sap_->ready()) {
        if (status_out) *status_out = 503;
        return @{@"ok": @NO, @"error": @"Configurator SAP unavailable"};
      }
      try {
        auto sig = cfg_sap_->sign(apple_auth::ByteView(
            static_cast<const uint8_t*>(plistBody.bytes), plistBody.length));
        sigBytes.assign(sig.begin(), sig.end());
      } catch (const std::exception& e) {
        cfg_sap_.reset();
        if (status_out) *status_out = 503;
        return @{@"ok": @NO, @"error": [NSString stringWithUTF8String:e.what()]};
      }
    }
    NSString* sigB64 = [[NSData dataWithBytes:sigBytes.data() length:sigBytes.size()]
        base64EncodedStringWithOptions:0];

    std::map<std::string, std::string> cookies;
    std::string pod;
    std::string storefront;
    NSString* curUrl = authUrl;
    HttpResponseEx lastResp;
    std::string amdErr;
    NSDictionary* amdHdrs = get_store_amd(false, &amdErr);

    for (int hop = 0; hop < 5; ++hop) {
      NSURL* parsedCur = [NSURL URLWithString:curUrl];
      if (!parsedCur || !is_apple_store_host(parsedCur.host)) {
        if (status_out) *status_out = 502;
        return @{@"ok": @NO, @"error": @"invalid auth redirect host"};
      }
      if (parsedCur.host.UTF8String) {
        std::string p = extract_pod_from_host(parsedCur.host.UTF8String);
        if (!p.empty()) pod = p;
      }

      NSMutableDictionary<NSString*, NSString*>* hdrs = [NSMutableDictionary dictionaryWithDictionary:@{
        @"User-Agent": [NSString stringWithUTF8String:kConfiguratorUserAgent],
        @"Content-Type": @"application/x-www-form-urlencoded; charset=utf-8",
        @"Accept-Language": @"en",
        @"X-Apple-Client-Application": [NSString stringWithUTF8String:kConfiguratorClientApp],
        @"X-Apple-TZ": @"0",
        @"X-Apple-ActionSignature": sigB64 ?: @"",
      }];
      if (amdHdrs) {
        for (NSString* k in @[@"X-Apple-AMD", @"X-Apple-AMD-M", @"X-Apple-AMD-RINFO"]) {
          if ([amdHdrs[k] isKindOfClass:[NSString class]] && [amdHdrs[k] length] > 0) {
            hdrs[k] = amdHdrs[k];
          }
        }
      }
      std::string ckHdr = format_cookie_map(cookies);
      if (!ckHdr.empty()) hdrs[@"Cookie"] = [NSString stringWithUTF8String:ckHdr.c_str()];

      lastResp = sync_https_request_ex(@"POST", curUrl, hdrs, plistBody, false);
      if (lastResp.set_cookies.count > 0) merge_cookies_into_map(cookies, lastResp.set_cookies);
      if (lastResp.storefront.length > 0 && lastResp.storefront.UTF8String) {
        storefront = lastResp.storefront.UTF8String;
      }
      if (lastResp.pod_hdr.length > 0 && lastResp.pod_hdr.UTF8String &&
          is_all_digits(lastResp.pod_hdr.UTF8String)) {
        pod = lastResp.pod_hdr.UTF8String;
      }

      if ((lastResp.status == 302 || lastResp.status == 307) && lastResp.location.length > 0) {
        NSURL* next = [NSURL URLWithString:lastResp.location relativeToURL:parsedCur].absoluteURL;
        if (!next || !is_apple_store_host(next.host)) break;
        curUrl = next.absoluteString;
        continue;
      }
      break;
    }

    if (lastResp.status != 200 || lastResp.body.length == 0) {
      logf("CFG    auth HTTP %ld err=%s", lastResp.status, lastResp.error.c_str());
      if (status_out) *status_out = 502;
      return @{@"ok": @NO, @"error": [NSString stringWithFormat:@"Store auth HTTP %ld", lastResp.status]};
    }

    std::string perr;
    NSDictionary* resDoc = parse_plist_dict(lastResp.body, &perr);
    if (!resDoc) {
      if (status_out) *status_out = 502;
      return @{@"ok": @NO, @"error": @"invalid Store auth plist"};
    }
    std::string dsidStr = plist_scalar_str(resDoc[@"dsPersonId"]);
    std::string tokStr = plist_scalar_str(resDoc[@"passwordToken"]);
    std::string failStr = plist_scalar_str(resDoc[@"failureType"]);
    std::string errCode = plist_scalar_str(resDoc[@"errorCode"]);
    std::string custMsg = plist_scalar_str(resDoc[@"customerMessage"]);
    bool statusZero = ([resDoc[@"status"] isKindOfClass:[NSNumber class]] &&
                       [(NSNumber*)resDoc[@"status"] integerValue] == 0);
    bool mAllowed = ([resDoc[@"m-allowed"] isKindOfClass:[NSNumber class]] &&
                     [(NSNumber*)resDoc[@"m-allowed"] boolValue]);

    if ((statusZero || mAllowed) && !dsidStr.empty() && !tokStr.empty()) {
      if (storefront.empty()) storefront = "143465-19,29";
      ConfiguratorSession sess;
      sess.dsid = dsidStr;
      sess.password_token = tokStr;
      sess.pod = pod;
      sess.storefront = storefront;
      sess.guid = guid;
      sess.cookies = std::move(cookies);
      {
        std::lock_guard<std::mutex> lk(mu_);
        cfg_session_ = sess;
        cfg_signed_in_at_ = std::chrono::steady_clock::now();
        save_configurator_session_locked();
      }
      logf("CFG    authenticated Configurator session dsid=%s pod=%s sf=%s cookies=%zu tok=%zu",
           sess.dsid.c_str(), sess.pod.empty() ? "default" : sess.pod.c_str(),
           sess.storefront.c_str(), sess.cookies.size(), sess.password_token.size());
      if (status_out) *status_out = 200;
      return @{
        @"ok": @YES,
        @"authenticated": @YES,
        @"dsid": [NSString stringWithUTF8String:sess.dsid.c_str()],
        @"pod": [NSString stringWithUTF8String:sess.pod.c_str()],
        @"storefront": [NSString stringWithUTF8String:sess.storefront.c_str()],
      };
    }

    bool needs2fa = (errCode == "-22947") ||
                    (failStr.empty() && custMsg == "MZFinance.BadLogin.Configurator_message");
    logf("CFG    auth rejected fail=%s errCode=%s needs2fa=%d msg=\"%s\"",
         failStr.c_str(), errCode.c_str(), needs2fa ? 1 : 0, custMsg.c_str());
    if (status_out) *status_out = 401;
    return @{
      @"ok": @NO,
      @"needs_2fa": @(needs2fa),
      @"failure_type": [NSString stringWithUTF8String:failStr.c_str()],
      @"error": [NSString stringWithUTF8String:(needs2fa ? "2FA code required" :
                                                (custMsg.empty() ? "Store auth rejected" : custMsg)).c_str()],
    };
  }

  // The apps in an App Store bundle, from its public web page: the catalog lookup above answers
  // nothing for a bundle. Empty when the item is not a bundle (the page is a 404 then).
  static std::vector<uint64_t> lookup_bundle_items(uint64_t itemId, const std::string& cc) {
    std::vector<uint64_t> items;
    NSString* url = [NSString stringWithFormat:@"https://apps.apple.com/%s/app-bundle/id%llu",
                     cc.c_str(), static_cast<unsigned long long>(itemId)];
    HttpResponseEx r = sync_https_request_ex(@"GET", url, @{
      @"User-Agent": [NSString stringWithUTF8String:kConfiguratorUserAgent],
      @"Accept": @"text/html",
    }, nil, true);
    if (r.status != 200 || r.body.length == 0) return items;
    NSData* head = [@"id=\"serialized-server-data\">" dataUsingEncoding:NSUTF8StringEncoding];
    NSData* tail = [@"</script>" dataUsingEncoding:NSUTF8StringEncoding];
    NSRange from = [r.body rangeOfData:head options:0 range:NSMakeRange(0, r.body.length)];
    if (from.location == NSNotFound) return items;
    NSUInteger start = NSMaxRange(from);
    NSRange to = [r.body rangeOfData:tail options:0 range:NSMakeRange(start, r.body.length - start)];
    if (to.location == NSNotFound) return items;
    id node = [NSJSONSerialization
        JSONObjectWithData:[r.body subdataWithRange:NSMakeRange(start, to.location - start)]
                   options:0 error:nil];
    auto dict_at = [](id obj, NSString* key) -> id {
      return [obj isKindOfClass:[NSDictionary class]] ? ((NSDictionary*)obj)[key] : nil;
    };
    node = dict_at(node, @"data");
    if (![node isKindOfClass:[NSArray class]] || [(NSArray*)node count] == 0) return items;
    node = ((NSArray*)node)[0];
    for (NSString* key in @[@"data", @"shelfMapping", @"bundleChildren", @"items"]) node = dict_at(node, key);
    if (![node isKindOfClass:[NSArray class]]) return items;
    for (id child in (NSArray*)node) {
      uint64_t child_id = strtoull(plist_scalar_str(dict_at(child, @"adamId")).c_str(), nullptr, 10);
      if (child_id != 0 && child_id != itemId &&
          std::find(items.begin(), items.end(), child_id) == items.end()) {
        items.push_back(child_id);
      }
    }
    return items;
  }

  // Acquire a plaintext universal iOS .ipa + SINF via Apple Configurator protocol:
  //   1) Optional public MDM catalog lookup to resolve externalVersionId
  //   2) DownloadDispatch.woa/wa/ent/download (if 9610 LicenseRequired + auto_purchase ->
  //      MZFinance.woa/wa/buyProduct STDQ/GAME then retry ent/download)
  //      If the requested version is refused (Mac variant), retry with the catalog's iPhone version
  //   3) Fallbacks: volumeStoreDownloadProduct -> DownloadDispatch /r/redownload
  // Returns normalized purchaseSuccess XML plist bytes on HTTP 200.
  // A bundle has no version of its own to acquire: it fails with the bundle's apps in bundle_out.
  bool configurator_acquire(const std::vector<uint8_t>& body, std::vector<uint8_t>& plist_out,
                            int* status_out, std::string* err_out, bool* needs_auth_out,
                            std::vector<uint64_t>* bundle_out) {
    plist_out.clear();
    if (bundle_out) bundle_out->clear();
    if (status_out) *status_out = 500;
    if (needs_auth_out) *needs_auth_out = false;

    NSData* raw = [NSData dataWithBytes:body.data() length:body.size()];
    id obj = [NSJSONSerialization JSONObjectWithData:raw options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) {
      if (status_out) *status_out = 400;
      if (err_out) *err_out = "invalid JSON body";
      return false;
    }
    NSDictionary* j = (NSDictionary*)obj;
    uint64_t itemId = strtoull(plist_scalar_str(j[@"item_id"]).c_str(), nullptr, 10);
    if (itemId == 0) {
      if (status_out) *status_out = 400;
      if (err_out) *err_out = "missing item_id";
      return false;
    }
    std::string reqEvid = plist_scalar_str(j[@"external_version_id"]);
    if (reqEvid == "0") reqEvid.clear();
    std::string reqDsid = plist_scalar_str(j[@"dsid"]);
    std::string reqPod = plist_scalar_str(j[@"pod"]);
    if (!reqPod.empty() && !is_all_digits(reqPod)) reqPod = extract_pod_from_host(reqPod);
    std::string reqSf = plist_scalar_str(j[@"storefront"]);
    std::string reqTok = plist_scalar_str(j[@"x_token"]);
    std::string reqCookie = plist_scalar_str(j[@"cookie"]);
    bool autoPurchase = true;
    if ([j[@"auto_purchase"] isKindOfClass:[NSNumber class]]) {
      autoPurchase = [(NSNumber*)j[@"auto_purchase"] boolValue];
    }
    bool savedSessionOnly = false;
    if ([j[@"saved_session_only"] isKindOfClass:[NSNumber class]]) {
      savedSessionOnly = [(NSNumber*)j[@"saved_session_only"] boolValue];
    }

    std::string guid;
    std::vector<uint8_t> hw6;
    ConfiguratorSession savedSess;
    {
      std::lock_guard<std::mutex> lk(mu_);
      guid = store_guid_;
      from_hex(store_guid_, hw6);
      savedSess = cfg_session_;
    }
    if (hw6.size() != 6) {
      if (status_out) *status_out = 500;
      if (err_out) *err_out = "invalid store_guid";
      return false;
    }

    // Build ordered credential candidates: saved Configurator session first, then appstored X-Token fallback.
    struct CredCand {
      const char* tag;
      bool is_saved;
      std::string dsid;
      std::string token;
      std::string pod;
      std::string storefront;
      std::string cookie_hdr;
    };
    std::vector<CredCand> cands;
    if (savedSess.valid() && (reqDsid.empty() || savedSess.dsid == reqDsid)) {
      cands.push_back({
          "cfg_session", true, savedSess.dsid, savedSess.password_token,
          savedSess.pod.empty() ? reqPod : savedSess.pod,
          savedSess.storefront.empty() ? (reqSf.empty() ? "143465-19,29" : reqSf) : savedSess.storefront,
          format_cookie_map(savedSess.cookies),
      });
    }
    if (!savedSessionOnly && !reqDsid.empty() && !reqTok.empty()) {
      cands.push_back({
          "store_xtoken", false, reqDsid, reqTok, reqPod,
          reqSf.empty() ? "143465-19,29" : reqSf, reqCookie,
      });
    }
    if (cands.empty()) {
      if (status_out) *status_out = 401;
      if (needs_auth_out) *needs_auth_out = true;
      if (err_out) *err_out = "no Store credentials available for Configurator acquire";
      return false;
    }

    // Build 9-byte Configurator serialNumber: 54c8b0a988 + hw6[2..5]
    uint8_t serial9[9] = {0x54, 0xc8, 0xb0, 0xa9, 0x88, hw6[2], hw6[3], hw6[4], hw6[5]};
    NSString* serialB64 = [[NSData dataWithBytes:serial9 length:sizeof(serial9)]
        base64EncodedStringWithOptions:0];

    std::string lastErr = "Configurator acquire failed";
    bool anyAuthErr = false;

    for (const auto& cred : cands) {
      uint64_t dsidNum = strtoull(cred.dsid.c_str(), nullptr, 10);
      if (dsidNum == 0) continue;

      // Resolve externalVersionId via public MDM catalog if missing
      std::string evid = reqEvid;
      if (evid.empty()) {
        std::string cc = country_code_for_storefront(cred.storefront);
        evid = lookup_ios_external_version(itemId, cc);
        logf("CFG    MDM lookup item=%llu cc=%s -> evid=%s",
             static_cast<unsigned long long>(itemId), cc.c_str(),
             evid.empty() ? "none" : evid.c_str());
        if (evid.empty()) {
          std::vector<uint64_t> bundle_items = lookup_bundle_items(itemId, cc);
          if (!bundle_items.empty()) {
            logf("CFG    item=%llu is a bundle of %zu apps",
                 static_cast<unsigned long long>(itemId), bundle_items.size());
            if (bundle_out) *bundle_out = std::move(bundle_items);
            if (status_out) *status_out = 502;
            if (err_out) *err_out = "app_bundle";
            return false;
          }
        }
      }

      // Generate kbsync bound to store_guid (hw6)
      std::string kbsyncB64;
      try {
        auto kb = apple_auth::generate_kbsync(dsidNum, apple_auth::ByteView(hw6.data(), hw6.size()));
        kbsyncB64 = apple_auth::base64(kb);
      } catch (const std::exception& e) {
        lastErr = std::string("kbsync failed: ") + e.what();
        continue;
      }

      auto make_headers = [&](NSString* contentType) -> NSMutableDictionary<NSString*, NSString*>* {
        NSMutableDictionary<NSString*, NSString*>* h = [NSMutableDictionary dictionaryWithDictionary:@{
          @"User-Agent": [NSString stringWithUTF8String:kConfiguratorUserAgent],
          @"Content-Type": contentType,
          @"Accept": @"*/*",
          @"Accept-Language": @"en",
          @"X-Apple-Client-Application": [NSString stringWithUTF8String:kConfiguratorClientApp],
          @"X-Apple-TZ": @"0",
          @"X-Dsid": [NSString stringWithUTF8String:cred.dsid.c_str()],
          @"iCloud-DSID": [NSString stringWithUTF8String:cred.dsid.c_str()],
          @"X-Apple-Store-Front": [NSString stringWithUTF8String:cred.storefront.c_str()],
          @"X-Token": [NSString stringWithUTF8String:cred.token.c_str()],
        }];
        if (!cred.cookie_hdr.empty()) {
          h[@"Cookie"] = [NSString stringWithUTF8String:cred.cookie_hdr.c_str()];
        }
        std::string aerr;
        NSDictionary* amd = get_store_amd(false, &aerr);
        if (amd) {
          for (NSString* k in @[@"X-Apple-AMD", @"X-Apple-AMD-M", @"X-Apple-AMD-RINFO"]) {
            if ([amd[k] isKindOfClass:[NSString class]] && [amd[k] length] > 0) h[k] = amd[k];
          }
        }
        return h;
      };

      auto post_with_amd_retry = [&](NSString* urlStr, NSString* contentType, NSDictionary* plistDict) -> HttpResponseEx {
        NSData* bodyData = encode_xml_plist(plistDict);
        HttpResponseEx r = sync_https_request_ex(@"POST", urlStr, make_headers(contentType), bodyData, false);
        bool needReprov = (r.amd_action.length > 0);
        if (!needReprov && r.status == 200 && r.body.length > 0) {
          std::string pe;
          NSDictionary* doc = parse_plist_dict(r.body, &pe);
          if (doc && plist_scalar_str(doc[@"failureType"]) == "5392") needReprov = true;
        }
        if (needReprov) {
          std::string aerr;
          (void)get_store_amd(true, &aerr);
          r = sync_https_request_ex(@"POST", urlStr, make_headers(contentType), bodyData, false);
        }
        return r;
      };

      auto try_extract_songlist = [&](const HttpResponseEx& resp, const char* stageTag,
                                      std::string& failOut, std::string& msgOut) -> bool {
        failOut.clear();
        msgOut.clear();
        if (resp.status != 200 || resp.body.length == 0) {
          msgOut = "HTTP " + std::to_string(resp.status);
          return false;
        }
        std::string pe;
        NSDictionary* doc = parse_plist_dict(resp.body, &pe);
        if (!doc) {
          msgOut = "not_plist";
          return false;
        }
        failOut = plist_scalar_str(doc[@"failureType"]);
        msgOut = plist_scalar_str(doc[@"customerMessage"]);
        if (!failOut.empty()) return false;
        NSArray* songs = [doc[@"songList"] isKindOfClass:[NSArray class]] ? (NSArray*)doc[@"songList"] : nil;
        if (songs.count == 0 || ![songs[0] isKindOfClass:[NSDictionary class]]) return false;
        NSDictionary* it0 = (NSDictionary*)songs[0];
        if (it0[@"dpInfo"] != nil || it0[@"dp-info"] != nil) {
          msgOut = "has_dpinfo";
          return false;
        }
        NSString* urlStr = [it0[@"URL"] isKindOfClass:[NSString class]] ? it0[@"URL"] : nil;
        NSURL* parsedUrl = urlStr.length ? [NSURL URLWithString:urlStr] : nil;
        if (!parsedUrl || ![parsedUrl.scheme.lowercaseString isEqualToString:@"https"] ||
            !is_apple_store_host(parsedUrl.host)) {
          msgOut = "bad_asset_url";
          return false;
        }
        // osxapps serves the Mac variant: not a zip, no usable SINF, nothing iOS can install.
        if ([parsedUrl.host.lowercaseString isEqualToString:@"osxapps.itunes.apple.com"]) {
          msgOut = "mac_asset";
          return false;
        }

        // Normalize into a clean purchaseSuccess XML plist that appstored accepts directly
        NSMutableDictionary* norm = [doc mutableCopy];
        norm[@"status"] = @0;
        norm[@"jingleDocType"] = @"purchaseSuccess";
        if (!norm[@"dsPersonId"]) {
          norm[@"dsPersonId"] = [NSString stringWithUTF8String:cred.dsid.c_str()];
        }
        [norm removeObjectForKey:@"failureType"];
        [norm removeObjectForKey:@"dialog"];
        [norm removeObjectForKey:@"authorized"];
        NSData* encoded = encode_xml_plist(norm);
        if (!encoded.length) return false;
        plist_out.assign(static_cast<const uint8_t*>(encoded.bytes),
                         static_cast<const uint8_t*>(encoded.bytes) + encoded.length);
        {
          std::lock_guard<std::mutex> lk(mu_);
          ++cfg_hits_;
        }
        NSArray* sinfs = [it0[@"sinfs"] isKindOfClass:[NSArray class]] ? it0[@"sinfs"] : nil;
        logf("CFG    acquire OK cred=%s stage=%s item=%llu evid=%s songs=%lu sinfs=%lu host=%s bytes=%zu",
             cred.tag, stageTag, static_cast<unsigned long long>(itemId),
             evid.empty() ? "none" : evid.c_str(),
             static_cast<unsigned long>(songs.count),
             static_cast<unsigned long>(sinfs.count),
             parsedUrl.host.UTF8String ?: "?", plist_out.size());
        return true;
      };

      auto run_ent_download = [&](std::string& failOut, std::string& msgOut) -> bool {
        if (evid.empty()) {
          msgOut = "no_evid";
          return false;
        }
        NSString* url = [NSString stringWithFormat:@"%s?guid=%s", kEntDownloadUrl, guid.c_str()];
        NSDictionary* payload = @{
          @"creditDisplay": @"",
          @"guid": [NSString stringWithUTF8String:guid.c_str()],
          @"kbsync": [NSString stringWithUTF8String:kbsyncB64.c_str()],
          @"salableAdamId": [NSString stringWithFormat:@"%llu", static_cast<unsigned long long>(itemId)],
          @"serialNumber": serialB64,
          @"externalVersionId": [NSString stringWithUTF8String:evid.c_str()],
        };
        HttpResponseEx r = post_with_amd_retry(url, @"application/x-www-form-urlencoded; charset=utf-8", payload);
        return try_extract_songlist(r, "ent/download", failOut, msgOut);
      };

      auto run_free_purchase = [&](std::string& failOut, std::string& msgOut) -> bool {
        NSString* host = cred.pod.empty()
            ? @"buy.itunes.apple.com"
            : [NSString stringWithFormat:@"p%s-buy.itunes.apple.com", cred.pod.c_str()];
        NSString* url = [NSString stringWithFormat:@"https://%@/WebObjects/MZFinance.woa/wa/buyProduct", host];
        const char* pricings[2] = {"STDQ", "GAME"};
        for (int pi = 0; pi < 2; ++pi) {
          NSDictionary* payload = @{
            @"appExtVrsId": @"0",
            @"buyWithoutAuthorization": @"true",
            @"clientCorrelationKey": [[NSUUID UUID] UUIDString],
            @"guid": [NSString stringWithUTF8String:guid.c_str()],
            @"hasAskedToFulfillPreorder": @"true",
            @"hasBeenAuthedForBuy": @YES,
            @"hasDoneAgeCheck": @"true",
            @"needDiv": @"0",
            @"origPage": [NSString stringWithFormat:@"Software-%llu", static_cast<unsigned long long>(itemId)],
            @"origPageLocation": @"Buy",
            @"price": @"0",
            @"pricingParameters": [NSString stringWithUTF8String:pricings[pi]],
            @"productType": @"C",
            @"salableAdamId": @(itemId),
          };
          HttpResponseEx r = post_with_amd_retry(url, @"application/x-apple-plist", payload);
          failOut.clear();
          msgOut.clear();
          if (r.status == 500) {
            logf("CFG    MZFinance buyProduct HTTP 500 (treating as license already exists) item=%llu",
                 static_cast<unsigned long long>(itemId));
            return true;
          }
          if (r.status != 200 || r.body.length == 0) {
            msgOut = "HTTP " + std::to_string(r.status);
            return false;
          }
          std::string pe;
          NSDictionary* doc = parse_plist_dict(r.body, &pe);
          if (!doc) {
            msgOut = "not_plist";
            return false;
          }
          failOut = plist_scalar_str(doc[@"failureType"]);
          msgOut = plist_scalar_str(doc[@"customerMessage"]);
          std::string jdt = plist_scalar_str(doc[@"jingleDocType"]);
          bool st0 = ([doc[@"status"] isKindOfClass:[NSNumber class]] &&
                      [(NSNumber*)doc[@"status"] integerValue] == 0);
          logf("CFG    MZFinance buyProduct cred=%s pp=%s item=%llu http=%ld fail=%s jdt=%s st0=%d msg=\"%s\"",
               cred.tag, pricings[pi], static_cast<unsigned long long>(itemId),
               r.status, failOut.c_str(), jdt.c_str(), st0 ? 1 : 0, msgOut.c_str());
          if (failOut == "5002" || (failOut.empty() && jdt == "purchaseSuccess" && st0)) {
            return true;
          }
          if (failOut == "2059" && pi == 0) continue;  // retry with GAME pricing
          return false;
        }
        return false;
      };

      std::string failCode;
      std::string failMsg;

      // Step 1: ent/download; if 9610 (LicenseRequired), purchase free license then retry it
      auto run_ent_licensed = [&]() -> bool {
        if (run_ent_download(failCode, failMsg)) return true;
        logf("CFG    ent/download miss cred=%s item=%llu fail=%s msg=\"%s\"",
             cred.tag, static_cast<unsigned long long>(itemId), failCode.c_str(), failMsg.c_str());
        if (failCode != "9610" || !autoPurchase) return false;
        std::string pFail;
        std::string pMsg;
        if (!run_free_purchase(pFail, pMsg)) {
          failCode = pFail;
          failMsg = pMsg;
          return false;
        }
        if (run_ent_download(failCode, failMsg)) return true;
        logf("CFG    ent/download retry miss cred=%s item=%llu fail=%s msg=\"%s\"",
             cred.tag, static_cast<unsigned long long>(itemId), failCode.c_str(), failMsg.c_str());
        return false;
      };
      if (run_ent_licensed()) {
        if (status_out) *status_out = 200;
        return true;
      }

      // Step 2: MZBuy (dt:1) sells an app that also has a Mac variant as that variant, so the
      // version appstored asks for can be one ent/download refuses (HTTP 403) and the fallbacks below
      // answer with a Mac asset. Ask the catalog for the iPhone version and use that from here on.
      // A 401 is about the credentials, not the version.
      if (!reqEvid.empty() && failCode.empty() && failMsg != "HTTP 401") {
        std::string cc = country_code_for_storefront(cred.storefront);
        std::string iosEvid = lookup_ios_external_version(itemId, cc);
        logf("CFG    MDM lookup item=%llu cc=%s refused evid=%s -> evid=%s",
             static_cast<unsigned long long>(itemId), cc.c_str(), evid.c_str(),
             iosEvid.empty() ? "none" : iosEvid.c_str());
        if (!iosEvid.empty() && iosEvid != evid) {
          evid = iosEvid;
          if (run_ent_licensed()) {
            if (status_out) *status_out = 200;
            return true;
          }
        }
      }

      auto is_auth_failure = [](const std::string& code, const std::string& msg) -> bool {
        return code == "1008" || code == "2034" || code == "2042" ||
               code == "5002" || msg == "HTTP 401" || msg == "Your password has changed.";
      };
      auto record_auth_failure = [&](const std::string& code, const std::string& msg) {
        const std::string& reason = !code.empty() ? code : msg;
        anyAuthErr = true;
        lastErr = "auth failed (" + reason + ")";
        if (cred.is_saved) {
          logf("CFG    saved Configurator token rejected (%s); clearing", reason.c_str());
          erase_configurator_session(cred.token);
        }
      };

      if (is_auth_failure(failCode, failMsg)) {
        record_auth_failure(failCode, failMsg);
        continue;
      }

      // Step 3: fallback volumeStoreDownloadProduct
      {
        NSString* host = cred.pod.empty()
            ? @"buy.itunes.apple.com"
            : [NSString stringWithFormat:@"p%s-buy.itunes.apple.com", cred.pod.c_str()];
        NSString* url = [NSString stringWithFormat:@"https://%@/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct?guid=%s",
                         host, guid.c_str()];
        NSMutableDictionary* payload = [NSMutableDictionary dictionaryWithDictionary:@{
          @"creditDisplay": @"",
          @"guid": [NSString stringWithUTF8String:guid.c_str()],
          @"salableAdamId": @(itemId),
          @"serialNumber": @"0",
        }];
        if (!evid.empty()) payload[@"externalVersionId"] = [NSString stringWithUTF8String:evid.c_str()];
        HttpResponseEx r = post_with_amd_retry(url, @"application/x-apple-plist", payload);
        std::string vFail, vMsg;
        if (try_extract_songlist(r, "volumeStore", vFail, vMsg)) {
          if (status_out) *status_out = 200;
          return true;
        }
        logf("CFG    volumeStore miss cred=%s item=%llu fail=%s msg=\"%s\"",
             cred.tag, static_cast<unsigned long long>(itemId), vFail.c_str(), vMsg.c_str());
        if (is_auth_failure(vFail, vMsg)) {
          record_auth_failure(vFail, vMsg);
          continue;
        }
      }

      // Step 4: fallback DownloadDispatch /r/redownload
      {
        NSString* url = [NSString stringWithFormat:@"%s?guid=%s", kRedownloadUrl, guid.c_str()];
        NSMutableDictionary* payload = [NSMutableDictionary dictionaryWithDictionary:@{
          @"creditDisplay": @"",
          @"guid": [NSString stringWithUTF8String:guid.c_str()],
          @"salableAdamId": @(itemId),
          @"serialNumber": @"0",
        }];
        if (!evid.empty()) payload[@"appExtVrsId"] = [NSString stringWithUTF8String:evid.c_str()];
        HttpResponseEx r = post_with_amd_retry(url, @"application/x-apple-plist", payload);
        std::string rFail, rMsg;
        if (try_extract_songlist(r, "redownload", rFail, rMsg)) {
          if (status_out) *status_out = 200;
          return true;
        }
        logf("CFG    redownload miss cred=%s item=%llu fail=%s msg=\"%s\"",
             cred.tag, static_cast<unsigned long long>(itemId), rFail.c_str(), rMsg.c_str());
        if (is_auth_failure(rFail, rMsg)) {
          record_auth_failure(rFail, rMsg);
          continue;
        }
      }

      if (!failMsg.empty()) lastErr = failMsg;
      else if (!failCode.empty()) lastErr = "failureType=" + failCode;
    }

    if (status_out) *status_out = anyAuthErr ? 401 : 502;
    if (needs_auth_out) *needs_auth_out = anyAuthErr;
    if (err_out) *err_out = lastErr;
    return false;
  }

  NSDictionary* health() {
    std::lock_guard<std::mutex> lk(mu_);
    return @{
      @"ok": @YES,
      @"apple_auth_version": [NSString stringWithUTF8String:apple_auth::version()],
      @"provisioned": @(gsa_profile_ != nullptr),
      @"store_provisioned": @(store_profile_ != nullptr),
      @"sap_ready": @(sap_ != nullptr && sap_->ready()),
      @"configurator_authenticated": @(cfg_session_.valid()),
      @"device_id": [NSString stringWithUTF8String:device_id_.c_str()],
      @"serial_number": [NSString stringWithUTF8String:serial_number_.c_str()],
      @"hardware_hex": [NSString stringWithUTF8String:to_hex(hw_.data(), hw_.size(), true).c_str()],
      @"store_guid": [NSString stringWithUTF8String:store_guid_.c_str()],
      @"routing_info": [NSString stringWithUTF8String:routing_info_.c_str()],
      @"gsa_hits": @(gsa_hits_),
      @"store_hits": @(store_hits_),
      @"md_hits": @(md_hits_),
      @"md_profiles": @(md_profiles_.size()),
      @"kbsync_hits": @(kbsync_hits_),
      @"sap_hits": @(sap_hits_),
      @"cfg_hits": @(cfg_hits_),
    };
  }

 private:
  std::string identity_path() const { return state_dir_ + "/identity.json"; }
  std::string gsa_profile_path() const { return state_dir_ + "/gsa_profile.bin"; }
  std::string store_profile_path() const { return state_dir_ + "/store_profile.bin"; }
  std::string configurator_session_path() const { return state_dir_ + "/configurator_session.json"; }
  std::string md_profile_path(uint64_t dsid) const {
    char buf[64];
    snprintf(buf, sizeof(buf), "/md_%llu.bin", static_cast<unsigned long long>(dsid));
    return state_dir_ + buf;
  }

  apple_auth::Profile* load_md_profile_locked(uint64_t dsid) {
    auto it = md_profiles_.find(dsid);
    if (it != md_profiles_.end() && it->second) return it->second.get();
    std::vector<uint8_t> raw;
    if (!read_file_bytes(md_profile_path(dsid), raw)) return nullptr;
    try {
      auto p = apple_auth::Profile::import_file(
          apple_auth::ByteView(raw.data(), raw.size()), hw_, kProfileFilename);
      auto up = std::make_unique<apple_auth::Profile>(std::move(p));
      apple_auth::Profile* ptr = up.get();
      md_profiles_[dsid] = std::move(up);
      logf("MD     loaded saved profile dsid=%llu (%zu bytes)",
           static_cast<unsigned long long>(dsid), raw.size());
      return ptr;
    } catch (const std::exception& e) {
      logf("WARN   saved MD profile invalid dsid=%llu (%s); unlinking",
           static_cast<unsigned long long>(dsid), e.what());
      unlink(md_profile_path(dsid).c_str());
      return nullptr;
    }
  }

  // Deterministic 10-char Apple Silicon serial derived identically to idroid-nacd.mm
  static std::string derive_serial_number(const apple_auth::HardwareId& hw,
                                          const std::string& device_id) {
    std::string seed = to_hex(hw.data(), hw.size(), false) + ":" + device_id + ":nac-arm64-v1";
    uint8_t d1[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(seed.data(), static_cast<CC_LONG>(seed.size()), d1);
    static const char kAlpha[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    char ser[11];
    for (int i = 0; i < 10; ++i) ser[i] = kAlpha[d1[16 + i] & 31u];
    ser[10] = '\0';
    return std::string(ser);
  }

  void load_or_create_identity_locked() {
    std::vector<uint8_t> raw;
    if (read_file_bytes(identity_path(), raw)) {
      NSData* d = [NSData dataWithBytes:raw.data() length:raw.size()];
      id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
      if ([obj isKindOfClass:[NSDictionary class]]) {
        NSDictionary* j = (NSDictionary*)obj;
        NSNumber* ver = j[@"schema_version"];
        NSString* did = j[@"device_id"];
        NSString* hwh = j[@"hardware_hex"];
        NSString* luh = j[@"local_user_hash"];
        NSString* sg = j[@"store_guid"];
        NSString* ri = j[@"routing_info"];
        std::vector<uint8_t> hb;
        if ([ver isKindOfClass:[NSNumber class]] && [ver intValue] == kIdentitySchemaVersion &&
            [did isKindOfClass:[NSString class]] && did.length == 36 &&
            [hwh isKindOfClass:[NSString class]] && from_hex([hwh UTF8String], hb) && hb.size() == 20 &&
            [luh isKindOfClass:[NSString class]] && luh.length == 64 &&
            [sg isKindOfClass:[NSString class]] && sg.length == 12) {
          device_id_ = [did UTF8String];
          memcpy(hw_.data(), hb.data(), 20);
          local_user_hash_ = [luh UTF8String];
          store_guid_ = [sg UTF8String];
          serial_number_ = derive_serial_number(hw_, device_id_);
          if ([ri isKindOfClass:[NSString class]]) routing_info_ = [ri UTF8String];
          logf("INIT   loaded v%d identity device_id=%s serial=%s routing=%s",
               kIdentitySchemaVersion, device_id_.c_str(), serial_number_.c_str(),
               routing_info_.empty() ? "(none)" : routing_info_.c_str());
          return;
        }
        logf("INIT   upgrading legacy identity to schema v%d (clearing old ADI profiles)",
             kIdentitySchemaVersion);
        unlink(gsa_profile_path().c_str());
        unlink(store_profile_path().c_str());
      }
    }
    device_id_ = [[[NSUUID UUID] UUIDString] UTF8String];
    arc4random_buf(hw_.data(), hw_.size());
    uint8_t lu_raw[32];
    arc4random_buf(lu_raw, sizeof(lu_raw));
    local_user_hash_ = to_hex(lu_raw, sizeof(lu_raw), true);
    uint8_t sg_raw[6];
    arc4random_buf(sg_raw, sizeof(sg_raw));
    store_guid_ = to_hex(sg_raw, sizeof(sg_raw), true);
    serial_number_ = derive_serial_number(hw_, device_id_);
    routing_info_.clear();
    save_identity_locked();
    logf("INIT   created v%d identity device_id=%s serial=%s store_guid=%s",
         kIdentitySchemaVersion, device_id_.c_str(), serial_number_.c_str(), store_guid_.c_str());
  }

  void save_identity_locked() {
    std::string hwh = to_hex(hw_.data(), hw_.size(), false);
    NSDictionary* j = @{
      @"schema_version": @(kIdentitySchemaVersion),
      @"device_id": [NSString stringWithUTF8String:device_id_.c_str()],
      @"hardware_hex": [NSString stringWithUTF8String:hwh.c_str()],
      @"local_user_hash": [NSString stringWithUTF8String:local_user_hash_.c_str()],
      @"store_guid": [NSString stringWithUTF8String:store_guid_.c_str()],
      @"routing_info": [NSString stringWithUTF8String:routing_info_.c_str()],
    };
    NSData* d = [NSJSONSerialization dataWithJSONObject:j options:NSJSONWritingPrettyPrinted error:nil];
    if (d) write_file_atomic(identity_path(), d.bytes, d.length);
  }

  void load_profiles_locked() {
    std::vector<uint8_t> raw;
    if (read_file_bytes(gsa_profile_path(), raw) && !routing_info_.empty()) {
      try {
        auto p = apple_auth::Profile::import_file(
            apple_auth::ByteView(raw.data(), raw.size()), hw_, kProfileFilename);
        gsa_profile_ = std::make_unique<apple_auth::Profile>(std::move(p));
        logf("INIT   loaded saved GSA ADI profile (%zu bytes)", raw.size());
      } catch (const std::exception& e) {
        logf("WARN   saved GSA profile invalid (%s); will re-provision", e.what());
        gsa_profile_.reset();
      }
    }
    raw.clear();
    if (read_file_bytes(store_profile_path(), raw)) {
      try {
        auto sp = apple_auth::Profile::import_file(
            apple_auth::ByteView(raw.data(), raw.size()), hw_, kProfileFilename);
        store_profile_ = std::make_unique<apple_auth::Profile>(std::move(sp));
        logf("INIT   loaded saved Store AMD profile (%zu bytes)", raw.size());
      } catch (const std::exception& e) {
        logf("WARN   saved Store AMD profile invalid (%s); will re-provision", e.what());
        store_profile_.reset();
      }
    }
  }

  NSDictionary<NSString*, NSString*>* gsa_headers() const {
    time_t now = time(nullptr);
    std::string ctime = utc_iso8601(now);
    return @{
      @"User-Agent": [NSString stringWithUTF8String:kProvUserAgent],
      @"Content-Type": @"application/x-www-form-urlencoded",
      @"X-Mme-Device-Id": [NSString stringWithUTF8String:device_id_.c_str()],
      @"X-Apple-I-MD-LU": [NSString stringWithUTF8String:local_user_hash_.c_str()],
      @"X-MMe-Client-Info": [NSString stringWithUTF8String:kClientInfoGsa],
      @"Accept": @"text/x-xml-plist",
      @"X-Apple-Client-App-Name": @"Xcode",
      @"X-Apple-I-Client-Bundle-Id": @"com.apple.dt.Xcode",
      @"X-Apple-App-Info": @"com.apple.gs.xcode.auth",
      @"X-Xcode-Version": @"27.0 (27A5218g)",
      @"X-Apple-I-SRL-NO": [NSString stringWithUTF8String:serial_number_.c_str()],
      @"X-Apple-I-Client-Time": [NSString stringWithUTF8String:ctime.c_str()],
      @"X-Apple-I-TimeZone": @"UTC",
      @"X-Apple-Locale": @"en_US",
    };
  }

  bool fetch_gsa_spim(NSString** start_url_out, NSString** end_url_out, NSData** spim_out,
                      std::string* err_out) {
    auto hdrs = gsa_headers();
    long st = 0;
    std::string herr;

    NSData* lookupData = sync_https_request(@"GET", @"https://gsa.apple.com/grandslam/GsService2/lookup",
                                            hdrs, nil, &st, &herr);
    if (!lookupData || st != 200) {
      std::string msg = "GSA lookup failed: HTTP " + std::to_string(st) + " " + herr;
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
    NSDictionary* lookup = parse_plist_dict(lookupData, &herr);
    NSDictionary* urls = [lookup[@"urls"] isKindOfClass:[NSDictionary class]] ? lookup[@"urls"] : nil;
    NSString* startUrl = [urls[@"midStartProvisioning"] isKindOfClass:[NSString class]] ? urls[@"midStartProvisioning"] : nil;
    NSString* endUrl = [urls[@"midFinishProvisioning"] isKindOfClass:[NSString class]] ? urls[@"midFinishProvisioning"] : nil;
    if (!startUrl || !endUrl) {
      std::string msg = "GSA lookup missing provisioning URLs";
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }

    NSData* emptyReq = encode_xml_plist(@{@"Header": @{}, @"Request": @{}});
    NSData* startData = sync_https_request(@"POST", startUrl, gsa_headers(), emptyReq, &st, &herr);
    if (!startData || st != 200) {
      std::string msg = "midStartProvisioning failed: HTTP " + std::to_string(st) + " " + herr;
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
    NSDictionary* startDoc = parse_plist_dict(startData, &herr);
    NSDictionary* startResp = [startDoc[@"Response"] isKindOfClass:[NSDictionary class]] ? startDoc[@"Response"] : nil;
    NSData* spim = startResp ? extract_binary_field(startResp, @"spim") : nil;
    if (!spim || spim.length == 0) {
      std::string msg = "midStartProvisioning missing spim";
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
    if (start_url_out) *start_url_out = startUrl;
    if (end_url_out) *end_url_out = endUrl;
    if (spim_out) *spim_out = spim;
    return true;
  }

  bool provision_gsa(std::string* err_out) {
    logf("PROV   starting GSA Anisette provisioning...");
    NSString* startUrl = nil;
    NSString* endUrl = nil;
    NSData* spim = nil;
    if (!fetch_gsa_spim(&startUrl, &endUrl, &spim, err_out)) return false;
    logf("PROV   midStartProvisioning OK (spim=%lu bytes)", static_cast<unsigned long>(spim.length));

    std::unique_ptr<apple_auth::ProvisioningSession> ps;
    std::string cpim_b64;
    try {
      ps = std::make_unique<apple_auth::ProvisioningSession>(
          apple_auth::ByteView(static_cast<const uint8_t*>(spim.bytes), spim.length),
          hw_, static_cast<uint32_t>(time(nullptr)), apple_auth::ProfilePlatform::mac);
      cpim_b64 = apple_auth::base64(ps->request());
    } catch (const std::exception& e) {
      std::string msg = std::string("ProvisioningSession init failed: ") + e.what();
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }

    long st = 0;
    std::string herr;
    NSData* finReq = encode_xml_plist(@{
      @"Header": @{},
      @"Request": @{@"cpim": [NSString stringWithUTF8String:cpim_b64.c_str()]},
    });
    NSData* finData = sync_https_request(@"POST", endUrl, gsa_headers(), finReq, &st, &herr);
    if (!finData || st != 200) {
      std::string msg = "midFinishProvisioning failed: HTTP " + std::to_string(st) + " " + herr;
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
    NSDictionary* finDoc = parse_plist_dict(finData, &herr);
    NSDictionary* finResp = [finDoc[@"Response"] isKindOfClass:[NSDictionary class]] ? finDoc[@"Response"] : nil;
    NSDictionary* statusDict = [finResp[@"Status"] isKindOfClass:[NSDictionary class]] ? finResp[@"Status"] : nil;
    NSNumber* ec = [statusDict[@"ec"] isKindOfClass:[NSNumber class]] ? statusDict[@"ec"] : nil;
    if (ec && [ec integerValue] != 0) {
      NSString* em = [statusDict[@"em"] isKindOfClass:[NSString class]] ? statusDict[@"em"] : @"";
      std::string msg = "midFinishProvisioning rejected ec=" + std::to_string([ec longLongValue]) +
                        " em=" + ([em UTF8String] ?: "");
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
    NSData* ptm = finResp ? extract_binary_field(finResp, @"ptm") : nil;
    NSData* tk = finResp ? extract_binary_field(finResp, @"tk") : nil;
    id rinfoObj = finResp[@"X-Apple-I-MD-RINFO"];
    NSString* rinfoStr = [rinfoObj isKindOfClass:[NSString class]] ? (NSString*)rinfoObj
                       : [rinfoObj isKindOfClass:[NSNumber class]] ? [(NSNumber*)rinfoObj stringValue]
                       : nil;
    if (!ptm || !tk || tk.length != 16) {
      std::string msg = "midFinishProvisioning missing ptm/tk";
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }

    try {
      apple_auth::Block tk_blk{};
      memcpy(tk_blk.data(), tk.bytes, 16);
      auto prof = ps->finish(apple_auth::ByteView(static_cast<const uint8_t*>(ptm.bytes), ptm.length), tk_blk);
      auto exported = prof.export_file(hw_, kProfileFilename);
      std::lock_guard<std::mutex> lk(mu_);
      routing_info_ = (rinfoStr && rinfoStr.length > 0) ? [rinfoStr UTF8String] : kDefaultRinfo;
      write_file_atomic(gsa_profile_path(), exported.data(), exported.size());
      save_identity_locked();
      gsa_profile_ = std::make_unique<apple_auth::Profile>(std::move(prof));
      logf("PROV   GSA Anisette provisioned! rinfo=%s mid=%s",
           routing_info_.c_str(), gsa_profile_->machine_id_header().c_str());
      return true;
    } catch (const std::exception& e) {
      std::string msg = std::string("ProvisioningSession finish failed: ") + e.what();
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
  }

  bool provision_store(std::string* err_out) {
    logf("STORE  starting Store AMD provisioning...");
    NSData* spim = nil;
    if (!fetch_gsa_spim(nullptr, nullptr, &spim, err_out)) return false;

    std::unique_ptr<apple_auth::ProvisioningSession> ps;
    std::string cpim_b64;
    try {
      ps = std::make_unique<apple_auth::ProvisioningSession>(
          apple_auth::ByteView(static_cast<const uint8_t*>(spim.bytes), spim.length),
          hw_, static_cast<uint32_t>(time(nullptr)), apple_auth::ProfileKind::store);
      cpim_b64 = apple_auth::base64(ps->request());
    } catch (const std::exception& e) {
      std::string msg = std::string("Store ProvisioningSession init failed: ") + e.what();
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }

    NSDictionary* storeHdrs = @{
      @"User-Agent": [NSString stringWithUTF8String:kStoreProvUserAgent],
      @"Content-Type": @"application/x-apple-plist",
      @"Accept-Language": @"en-US",
    };
    NSData* body = encode_xml_plist(@{
      @"clientData": [NSString stringWithUTF8String:cpim_b64.c_str()],
      @"guid": [NSString stringWithUTF8String:store_guid_.c_str()],
    });
    long st = 0;
    std::string herr;
    NSData* resp = sync_https_request(@"POST", [NSString stringWithUTF8String:kStoreFinishUrl],
                                      storeHdrs, body, &st, &herr);
    if (!resp || st != 200) {
      std::string msg = "Store AMD finish failed: HTTP " + std::to_string(st) + " " + herr;
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
    NSDictionary* doc = parse_plist_dict(resp, &herr);
    NSData* si = doc ? extract_binary_field(doc, @"settingInfo") : nil;
    NSData* tk = doc ? extract_binary_field(doc, @"transportKey") : nil;
    if (!si || si.length == 0 || !tk || tk.length != 16) {
      std::string msg = "Store AMD finish missing settingInfo/transportKey";
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }

    try {
      apple_auth::Block tk_blk{};
      memcpy(tk_blk.data(), tk.bytes, 16);
      auto prof = ps->finish(apple_auth::ByteView(static_cast<const uint8_t*>(si.bytes), si.length), tk_blk);
      auto exported = prof.export_file(hw_, kProfileFilename);
      std::lock_guard<std::mutex> lk(mu_);
      write_file_atomic(store_profile_path(), exported.data(), exported.size());
      save_identity_locked();
      store_profile_ = std::make_unique<apple_auth::Profile>(std::move(prof));
      logf("STORE  Store AMD provisioned! (%zu bytes)", exported.size());
      return true;
    } catch (const std::exception& e) {
      std::string msg = std::string("Store ProvisioningSession finish failed: ") + e.what();
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
  }

  bool prepare_sap(std::string* err_out) {
    logf("SAP    initializing SAP-200 session...");
    long st = 0;
    std::string herr;
    NSDictionary* hdrs = @{@"User-Agent": [NSString stringWithUTF8String:kStoreUserAgent]};
    NSData* bagData = sync_https_request(@"GET", @"https://init.itunes.apple.com/bag.xml?ix=6",
                                         hdrs, nil, &st, &herr);
    if (!bagData || st != 200) {
      std::string msg = "Store bag fetch failed: HTTP " + std::to_string(st) + " " + herr;
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
    NSDictionary* bag = parse_plist_dict(bagData, &herr);
    NSString* certUrl = [bag[@"sign-sap-setup-cert"] isKindOfClass:[NSString class]] ? bag[@"sign-sap-setup-cert"] : nil;
    NSString* setupUrl = [bag[@"sign-sap-setup"] isKindOfClass:[NSString class]] ? bag[@"sign-sap-setup"] : nil;
    if (!certUrl || !setupUrl) {
      std::string msg = "Store bag missing SAP URLs";
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }

    NSData* certRespData = sync_https_request(@"GET", certUrl, hdrs, nil, &st, &herr);
    if (!certRespData || st != 200) {
      std::string msg = "SAP cert fetch failed: HTTP " + std::to_string(st) + " " + herr;
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
    NSDictionary* certDoc = parse_plist_dict(certRespData, &herr);
    NSData* certBytes = certDoc ? extract_binary_field(certDoc, @"sign-sap-setup-cert") : nil;
    if (!certBytes || certBytes.length == 0) {
      std::string msg = "SAP cert plist missing sign-sap-setup-cert";
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }

    try {
      auto pending = std::make_unique<apple_auth::SapSession>(
          apple_auth::ByteView(static_cast<const uint8_t*>(certBytes.bytes), certBytes.length),
          apple_auth::SapPlatform::macos);
      auto req_view = pending->request();
      NSData* reqBuf = [NSData dataWithBytes:req_view.data() length:req_view.size()];
      NSData* setupBody = encode_xml_plist(@{@"sign-sap-setup-buffer": reqBuf});
      NSDictionary* setupHdrs = @{
        @"User-Agent": [NSString stringWithUTF8String:kStoreUserAgent],
        @"Content-Type": @"application/x-plist",
      };
      NSData* setupRespData = sync_https_request(@"POST", setupUrl, setupHdrs, setupBody, &st, &herr);
      if (!setupRespData || st != 200) {
        std::string msg = "SAP setup failed: HTTP " + std::to_string(st) + " " + herr;
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }
      NSDictionary* setupDoc = parse_plist_dict(setupRespData, &herr);
      NSData* replyBuf = setupDoc ? extract_binary_field(setupDoc, @"sign-sap-setup-buffer") : nil;
      if (!replyBuf || replyBuf.length == 0) {
        std::string msg = "SAP setup missing sign-sap-setup-buffer";
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }
      pending->finish(apple_auth::ByteView(static_cast<const uint8_t*>(replyBuf.bytes), replyBuf.length));
      {
        std::lock_guard<std::mutex> lk(mu_);
        sap_ = std::move(pending);
      }
      logf("SAP    SAP-200 session ready!");
      return true;
    } catch (const std::exception& e) {
      std::string msg = std::string("SapSession failed: ") + e.what();
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
  }

  void load_configurator_session_locked() {
    std::vector<uint8_t> raw;
    if (!read_file_bytes(configurator_session_path(), raw)) return;
    NSData* d = [NSData dataWithBytes:raw.data() length:raw.size()];
    id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) return;
    NSDictionary* j = (NSDictionary*)obj;
    std::string g = plist_scalar_str(j[@"guid"]);
    std::string dsid = plist_scalar_str(j[@"dsid"]);
    std::string tok = plist_scalar_str(j[@"password_token"]);
    if (g != store_guid_ || dsid.empty() || tok.empty()) return;
    cfg_session_.guid = g;
    cfg_session_.dsid = dsid;
    cfg_session_.password_token = tok;
    cfg_session_.pod = plist_scalar_str(j[@"pod"]);
    cfg_session_.storefront = plist_scalar_str(j[@"storefront"]);
    cfg_session_.cookies.clear();
    if ([j[@"cookies"] isKindOfClass:[NSDictionary class]]) {
      NSDictionary* ck = (NSDictionary*)j[@"cookies"];
      for (id k in ck) {
        if ([k isKindOfClass:[NSString class]] && [ck[k] isKindOfClass:[NSString class]]) {
          cfg_session_.cookies[[(NSString*)k UTF8String]] = [(NSString*)ck[k] UTF8String];
        }
      }
    }
    logf("INIT   loaded saved Configurator session dsid=%s pod=%s cookies=%zu",
         cfg_session_.dsid.c_str(),
         cfg_session_.pod.empty() ? "default" : cfg_session_.pod.c_str(),
         cfg_session_.cookies.size());
  }

  void save_configurator_session_locked() {
    NSMutableDictionary* ck = [NSMutableDictionary dictionaryWithCapacity:cfg_session_.cookies.size()];
    for (const auto& kv : cfg_session_.cookies) {
      ck[[NSString stringWithUTF8String:kv.first.c_str()]] =
          [NSString stringWithUTF8String:kv.second.c_str()];
    }
    NSDictionary* j = @{
      @"guid": [NSString stringWithUTF8String:cfg_session_.guid.c_str()],
      @"dsid": [NSString stringWithUTF8String:cfg_session_.dsid.c_str()],
      @"password_token": [NSString stringWithUTF8String:cfg_session_.password_token.c_str()],
      @"pod": [NSString stringWithUTF8String:cfg_session_.pod.c_str()],
      @"storefront": [NSString stringWithUTF8String:cfg_session_.storefront.c_str()],
      @"cookies": ck,
    };
    NSData* d = [NSJSONSerialization dataWithJSONObject:j options:0 error:nil];
    if (d) write_file_atomic(configurator_session_path(), d.bytes, d.length);
  }

  static std::string lookup_ios_external_version(uint64_t itemId, const std::string& cc) {
    NSDictionary<NSString*, NSString*>* hdrs = @{
      @"User-Agent": [NSString stringWithUTF8String:kConfiguratorUserAgent],
      @"Accept": @"application/json",
    };
    const char* platforms[3] = {"enterprisestore", "iphone", "ipad"};
    NSString* idKey = [NSString stringWithFormat:@"%llu", static_cast<unsigned long long>(itemId)];
    for (int i = 0; i < 3; ++i) {
      NSString* url = [NSString stringWithFormat:
          @"https://uclient-api.itunes.apple.com/WebObjects/MZStorePlatform.woa/wa/lookup"
           "?version=2&id=%llu&p=mdm-lockup&caller=MDM&platform=%s&cc=%s&l=en",
          static_cast<unsigned long long>(itemId), platforms[i], cc.c_str()];
      HttpResponseEx r = sync_https_request_ex(@"GET", url, hdrs, nil, true);
      if (r.status != 200 || r.body.length == 0) continue;
      id obj = [NSJSONSerialization JSONObjectWithData:r.body options:0 error:nil];
      if (![obj isKindOfClass:[NSDictionary class]]) continue;
      NSDictionary* results = [((NSDictionary*)obj)[@"results"] isKindOfClass:[NSDictionary class]]
          ? ((NSDictionary*)obj)[@"results"] : nil;
      NSDictionary* entry = [results[idKey] isKindOfClass:[NSDictionary class]] ? results[idKey] : nil;
      NSArray* offers = [entry[@"offers"] isKindOfClass:[NSArray class]] ? entry[@"offers"] : nil;
      if (offers.count == 0 || ![offers[0] isKindOfClass:[NSDictionary class]]) continue;
      NSDictionary* ver = [offers[0][@"version"] isKindOfClass:[NSDictionary class]]
          ? offers[0][@"version"] : nil;
      std::string extId = plist_scalar_str(ver[@"externalId"]);
      if (!extId.empty() && extId != "0" && is_all_digits(extId)) return extId;
    }
    return "";
  }

  bool prepare_configurator_sap(NSString* certUrl, NSString* setupUrl, std::string* err_out) {
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (cfg_sap_ && cfg_sap_->ready()) return true;
    }
    NSDictionary<NSString*, NSString*>* certHdrs = @{
      @"User-Agent": [NSString stringWithUTF8String:kConfiguratorUserAgent],
      @"Accept-Language": @"en",
      @"X-Apple-Client-Application": [NSString stringWithUTF8String:kConfiguratorClientApp],
    };
    HttpResponseEx certResp = sync_https_request_ex(@"GET", certUrl, certHdrs, nil, true);
    if (certResp.status != 200 || certResp.body.length == 0) {
      if (err_out) *err_out = "Configurator SAP cert fetch failed HTTP " + std::to_string(certResp.status);
      return false;
    }
    std::string perr;
    NSDictionary* certDoc = parse_plist_dict(certResp.body, &perr);
    NSData* certBytes = certDoc ? extract_binary_field(certDoc, @"sign-sap-setup-cert") : nil;
    if (!certBytes.length) {
      if (err_out) *err_out = "Configurator SAP cert missing sign-sap-setup-cert";
      return false;
    }

    NSString* setupCandidates[2] = {
      [NSString stringWithUTF8String:kConfiguratorSapSetupUrl],
      setupUrl,
    };
    std::string lastErr = "Configurator SAP setup failed";
    for (int si = 0; si < 2; ++si) {
      NSString* su = setupCandidates[si];
      if (!su.length || (si == 1 && [su isEqualToString:setupCandidates[0]])) continue;
      try {
        auto pending = std::make_unique<apple_auth::SapSession>(
            apple_auth::ByteView(static_cast<const uint8_t*>(certBytes.bytes), certBytes.length),
            apple_auth::SapPlatform::macos);
        auto req_view = pending->request();
        NSData* reqBuf = [NSData dataWithBytes:req_view.data() length:req_view.size()];
        NSData* setupBody = encode_xml_plist(@{@"sign-sap-setup-buffer": reqBuf});
        NSDictionary<NSString*, NSString*>* setupHdrs = @{
          @"User-Agent": [NSString stringWithUTF8String:kConfiguratorUserAgent],
          @"Content-Type": @"application/x-plist",
          @"Accept-Language": @"en",
          @"X-Apple-Client-Application": [NSString stringWithUTF8String:kConfiguratorClientApp],
        };
        HttpResponseEx sresp = sync_https_request_ex(@"POST", su, setupHdrs, setupBody, true);
        if (sresp.status != 200 || sresp.body.length == 0) {
          lastErr = "Configurator SAP setup HTTP " + std::to_string(sresp.status);
          continue;
        }
        NSDictionary* sdoc = parse_plist_dict(sresp.body, &perr);
        NSData* replyBuf = sdoc ? extract_binary_field(sdoc, @"sign-sap-setup-buffer") : nil;
        if (!replyBuf.length) {
          lastErr = "Configurator SAP setup missing reply buffer";
          continue;
        }
        pending->finish(apple_auth::ByteView(static_cast<const uint8_t*>(replyBuf.bytes), replyBuf.length));
        {
          std::lock_guard<std::mutex> lk(mu_);
          cfg_sap_ = std::move(pending);
        }
        logf("CFG    Configurator SAP-200 session ready");
        return true;
      } catch (const std::exception& e) {
        lastErr = std::string("Configurator SapSession failed: ") + e.what();
      }
    }
    if (err_out) *err_out = lastErr;
    return false;
  }

  std::string state_dir_;
  std::mutex mu_;
  // Serializes the provisioning that talks to Apple. It is taken before mu_, and the network calls
  // run while only this one is held, so a slow Apple endpoint cannot stop the daemon answering.
  std::mutex prov_mu_;
  std::string device_id_;
  apple_auth::HardwareId hw_{};
  std::string local_user_hash_;
  std::string store_guid_;
  std::string serial_number_;
  std::string routing_info_;
  std::unique_ptr<apple_auth::Profile> gsa_profile_;
  std::unique_ptr<apple_auth::Profile> store_profile_;
  std::unordered_map<uint64_t, std::unique_ptr<apple_auth::Profile>> md_profiles_;
  std::unique_ptr<apple_auth::SapSession> sap_;
  std::unique_ptr<apple_auth::SapSession> cfg_sap_;
  std::atomic<int> cfg_auth_running_{0};
  ConfiguratorSession cfg_session_;
  std::chrono::steady_clock::time_point cfg_signed_in_at_{};
  StoreProvSlot store_prov_slots_[kMaxProvSlots];
  uint32_t next_prov_sid_ = 0;
  uint64_t gsa_hits_ = 0;
  uint64_t store_hits_ = 0;
  uint64_t md_hits_ = 0;
  uint64_t kbsync_hits_ = 0;
  uint64_t sap_hits_ = 0;
  uint64_t cfg_hits_ = 0;
};

AuthState* g_state = nullptr;

void write_http_response(int fd, int code, const char* status_text, const char* content_type,
                         const void* body, size_t body_len) {
  char hdr[512];
  int hlen = snprintf(hdr, sizeof(hdr),
                      "HTTP/1.1 %d %s\r\n"
                      "Content-Type: %s\r\n"
                      "Content-Length: %zu\r\n"
                      "Cache-Control: no-store\r\n"
                      "Connection: close\r\n\r\n",
                      code, status_text, content_type, body_len);
  auto send_buf = [fd](const uint8_t* p, size_t n) {
    while (n > 0) {
      ssize_t w = write(fd, p, n);
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) break;
      p += w;
      n -= static_cast<size_t>(w);
    }
  };
  send_buf(reinterpret_cast<const uint8_t*>(hdr), static_cast<size_t>(hlen));
  if (body && body_len > 0) send_buf(static_cast<const uint8_t*>(body), body_len);
}

void write_json(int fd, int code, const char* status_text, NSDictionary* obj) {
  NSData* d = [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
  if (!d) {
    const char* err = "{\"error\":\"json encode failed\"}";
    write_http_response(fd, 500, "Internal Server Error", "application/json", err, strlen(err));
    return;
  }
  write_http_response(fd, code, status_text, "application/json", d.bytes, d.length);
}

std::string query_param(const std::string& target, const std::string& key) {
  auto q = target.find('?');
  if (q == std::string::npos) return "";
  std::string qs = target.substr(q + 1);
  size_t pos = 0;
  while (pos < qs.size()) {
    size_t amp = qs.find('&', pos);
    std::string pair = (amp == std::string::npos) ? qs.substr(pos) : qs.substr(pos, amp - pos);
    size_t eq = pair.find('=');
    if (eq != std::string::npos && pair.substr(0, eq) == key) {
      return pair.substr(eq + 1);
    }
    if (amp == std::string::npos) break;
    pos = amp + 1;
  }
  return "";
}

void* handle_http_client(void* arg) {
  int fd = static_cast<int>(reinterpret_cast<intptr_t>(arg));
  @autoreleasepool {
    struct timeval tv{15, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    std::vector<uint8_t> buf;
    buf.reserve(4096);
    uint8_t tmp[4096];
    size_t hdr_end = std::string::npos;
    size_t content_len = 0;

    while (buf.size() < 262144) {
      ssize_t r = read(fd, tmp, sizeof(tmp));
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) break;
      buf.insert(buf.end(), tmp, tmp + r);
      if (hdr_end == std::string::npos && buf.size() >= 4) {
        std::string_view sv(reinterpret_cast<const char*>(buf.data()), buf.size());
        size_t pos = sv.find("\r\n\r\n");
        if (pos != std::string_view::npos) {
          hdr_end = pos + 4;
          std::string hdrs(sv.substr(0, pos));
          size_t lp = 0;
          while (lp < hdrs.size()) {
            size_t eol = hdrs.find("\r\n", lp);
            std::string line = (eol == std::string::npos) ? hdrs.substr(lp) : hdrs.substr(lp, eol - lp);
            std::string lower = line;
            for (char& c : lower) if (c >= 'A' && c <= 'Z') c += ('a' - 'A');
            if (lower.rfind("content-length:", 0) == 0) {
              content_len = strtoull(line.c_str() + 15, nullptr, 10);
            }
            if (eol == std::string::npos) break;
            lp = eol + 2;
          }
        }
      }
      if (hdr_end != std::string::npos && buf.size() >= hdr_end + content_len) break;
    }

    if (hdr_end == std::string::npos) {
      close(fd);
      return nullptr;
    }

    std::string first_line(reinterpret_cast<const char*>(buf.data()),
                           std::string_view(reinterpret_cast<const char*>(buf.data()), hdr_end).find("\r\n"));
    size_t sp1 = first_line.find(' ');
    size_t sp2 = (sp1 != std::string::npos) ? first_line.find(' ', sp1 + 1) : std::string::npos;
    if (sp1 == std::string::npos || sp2 == std::string::npos) {
      write_json(fd, 400, "Bad Request", @{@"error": @"malformed request"});
      close(fd);
      return nullptr;
    }
    std::string method = first_line.substr(0, sp1);
    std::string target = first_line.substr(sp1 + 1, sp2 - sp1 - 1);
    std::string path = target.substr(0, target.find('?'));
    std::vector<uint8_t> req_body;
    if (buf.size() > hdr_end) {
      size_t avail = buf.size() - hdr_end;
      size_t take = content_len > 0 ? std::min(avail, content_len) : avail;
      req_body.assign(buf.begin() + hdr_end, buf.begin() + hdr_end + take);
    }

    const std::string_view head(reinterpret_cast<const char*>(buf.data()), hdr_end);
    if (!idroid::is_local_client_request(head)) {
      write_json(fd, 403, "Forbidden", @{@"error": @"forbidden"});
      close(fd);
      return nullptr;
    }

    if (method == "GET" && path == "/health") {
      write_json(fd, 200, "OK", g_state->health());
    } else if (method == "GET" && (path == "/" || path == "/v1/anisette" || path == "/anisette" || path == "/reprovision")) {
      std::string err;
      bool force = (path == "/reprovision");
      NSDictionary* res = g_state->get_gsa_anisette(force, &err);
      if (res) {
        write_json(fd, 200, "OK", res);
      } else {
        write_json(fd, 503, "Service Unavailable",
                   @{@"error": [NSString stringWithUTF8String:err.c_str()]});
      }
    } else if (method == "POST" && path == "/v1/erase") {
      g_state->erase_gsa();
      write_json(fd, 200, "OK", @{@"erased": @YES});
    } else if (method == "GET" && path == "/store") {
      std::string err;
      NSDictionary* res = g_state->get_store_amd(false, &err);
      if (res) {
        write_json(fd, 200, "OK", res);
      } else {
        write_json(fd, 503, "Service Unavailable",
                   @{@"error": [NSString stringWithUTF8String:err.c_str()]});
      }
    } else if (method == "POST" && path == "/store/erase") {
      g_state->erase_store_amd();
      write_json(fd, 200, "OK", @{@"erased": @YES});
    } else if (method == "POST" && path == "/store/start") {
      int st = 500;
      std::string err;
      NSDictionary* res = g_state->start_prov(UINT64_MAX, true, req_body, &st, &err);
      if (res) {
        write_json(fd, 200, "OK", res);
      } else {
        write_json(fd, st, st == 400 ? "Bad Request" : "Internal Server Error",
                   @{@"error": [NSString stringWithUTF8String:err.c_str()]});
      }
    } else if (method == "POST" && path == "/store/finish") {
      uint32_t sid = static_cast<uint32_t>(strtoul(query_param(target, "session_id").c_str(), nullptr, 10));
      int st = 500;
      std::string err;
      if (g_state->finish_prov(UINT64_MAX, true, sid, req_body, &st, &err)) {
        write_json(fd, 200, "OK", @{@"status": @"ok"});
      } else {
        write_json(fd, st, st == 404 ? "Not Found" : "Bad Request",
                   @{@"error": [NSString stringWithUTF8String:err.c_str()]});
      }
    } else if (path == "/md") {
      uint64_t dsid = strtoull(query_param(target, "dsid").c_str(), nullptr, 10);
      if (dsid == 0) {
        write_json(fd, 400, "Bad Request", @{@"error": @"missing dsid"});
      } else if (method == "DELETE") {
        g_state->erase_md_profile(dsid);
        write_json(fd, 200, "OK", @{@"erased": @YES});
      } else if (method == "GET") {
        int st = 500;
        std::string err;
        NSDictionary* res = g_state->get_md_headers(dsid, &st, &err);
        if (res && st == 200) {
          write_json(fd, 200, "OK", res);
        } else if (st == 404) {
          write_json(fd, 404, "Not Found", @{@"provisioned": @NO});
        } else {
          write_json(fd, st, st == 400 ? "Bad Request" : "Internal Server Error",
                     @{@"error": [NSString stringWithUTF8String:err.c_str()]});
        }
      } else {
        write_json(fd, 405, "Method Not Allowed", @{@"error": @"method not allowed"});
      }
    } else if (method == "POST" && path == "/md/erase") {
      uint64_t dsid = strtoull(query_param(target, "dsid").c_str(), nullptr, 10);
      if (dsid == 0) {
        write_json(fd, 400, "Bad Request", @{@"error": @"missing dsid"});
      } else {
        g_state->erase_md_profile(dsid);
        write_json(fd, 200, "OK", @{@"erased": @YES});
      }
    } else if (method == "POST" && path == "/md/start") {
      uint64_t dsid = strtoull(query_param(target, "dsid").c_str(), nullptr, 10);
      int st = 500;
      std::string err;
      NSDictionary* res = g_state->start_prov(dsid, false, req_body, &st, &err);
      if (res) {
        write_json(fd, 200, "OK", res);
      } else {
        write_json(fd, st, st == 400 ? "Bad Request" : "Internal Server Error",
                   @{@"error": [NSString stringWithUTF8String:err.c_str()]});
      }
    } else if (method == "POST" && path == "/md/finish") {
      uint64_t dsid = strtoull(query_param(target, "dsid").c_str(), nullptr, 10);
      uint32_t sid = static_cast<uint32_t>(strtoul(query_param(target, "session_id").c_str(), nullptr, 10));
      int st = 500;
      std::string err;
      if (g_state->finish_prov(dsid, false, sid, req_body, &st, &err)) {
        write_json(fd, 200, "OK", @{@"status": @"ok"});
      } else {
        write_json(fd, st, st == 404 ? "Not Found" : "Bad Request",
                   @{@"error": [NSString stringWithUTF8String:err.c_str()]});
      }
    } else if (method == "GET" && (path == "/kbsync" || path == "/v1/kbsync")) {
      std::string dsid_s = query_param(target, "dsid");
      std::string hw_s = query_param(target, "hw");
      uint64_t dsid = strtoull(dsid_s.c_str(), nullptr, 10);
      if (dsid == 0) {
        write_json(fd, 400, "Bad Request", @{@"error": @"missing dsid"});
      } else {
        std::string err;
        NSDictionary* res = g_state->get_kbsync(dsid, hw_s, &err);
        if (res) {
          write_json(fd, 200, "OK", res);
        } else {
          write_json(fd, 500, "Internal Server Error",
                     @{@"error": [NSString stringWithUTF8String:err.c_str()]});
        }
      }
    } else if (method == "POST" && (path == "/v1/mescal-sign" || path == "/sign")) {
      std::vector<uint8_t> sig;
      std::string err;
      if (g_state->mescal_sign(req_body, sig, &err)) {
        write_http_response(fd, 200, "OK", "application/octet-stream", sig.data(), sig.size());
      } else {
        write_json(fd, 503, "Service Unavailable",
                   @{@"error": [NSString stringWithUTF8String:err.c_str()]});
      }
    } else if (method == "GET" && path == "/v1/configurator/status") {
      write_json(fd, 200, "OK", g_state->configurator_status());
    } else if (method == "POST" && path == "/v1/configurator/erase") {
      g_state->erase_configurator_session();
      write_json(fd, 200, "OK", @{@"erased": @YES});
    } else if (method == "POST" && path == "/v1/configurator/auth") {
      int st = 500;
      NSDictionary* res = g_state->configurator_auth(req_body, &st);
      const char* text = (st == 200) ? "OK" : (st == 400 ? "Bad Request" :
                         (st == 401 ? "Unauthorized" : "Service Unavailable"));
      write_json(fd, st, text, res ?: @{@"ok": @NO});
    } else if (method == "POST" && path == "/v1/configurator/acquire") {
      std::vector<uint8_t> plist;
      int st = 500;
      std::string err;
      bool needs_auth = false;
      std::vector<uint64_t> bundle;
      if (g_state->configurator_acquire(req_body, plist, &st, &err, &needs_auth, &bundle)) {
        write_http_response(fd, 200, "OK", "application/x-apple-plist", plist.data(), plist.size());
      } else {
        const char* text = (st == 400) ? "Bad Request" : (st == 401 ? "Unauthorized" : "Bad Gateway");
        NSMutableArray<NSNumber*>* bundle_items = [NSMutableArray array];
        for (uint64_t item : bundle) [bundle_items addObject:@(item)];
        write_json(fd, st, text, @{
          @"ok": @NO,
          @"needs_auth": @(needs_auth),
          @"error": [NSString stringWithUTF8String:err.c_str()],
          @"bundle_items": bundle_items,
        });
      }
    } else {
      write_json(fd, 404, "Not Found", @{@"error": @"not found"});
    }
    close(fd);
  }
  return nullptr;
}

void on_sig(int) { g_stop.store(true); }

}  // namespace

int main(int argc, char** argv) {
  @autoreleasepool {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);
    idroid_daemon_setup("anisetted");

    uint16_t port = kDefaultPort;
    std::string state_dir = default_state_dir();
    bool test_once = false;

    for (int i = 1; i < argc; ++i) {
      if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
        port = static_cast<uint16_t>(atoi(argv[++i]));
      } else if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) {
        state_dir = argv[++i];
      } else if (strcmp(argv[i], "--test-once") == 0) {
        test_once = true;
      }
    }

    g_log_stderr = test_once;
    log_open();
    logf("START  idroid-anisetted v%s pid=%d apple-auth=%s state=%s port=%u",
         IDROID_PKG_VERSION, getpid(), apple_auth::version(), state_dir.c_str(), port);

    AuthState state(state_dir);
    state.init();
    g_state = &state;

    if (test_once) {
      std::string err;
      NSDictionary* ani = state.get_gsa_anisette(false, &err);
      if (!ani) {
        logf("TEST   GSA anisette FAILED: %s", err.c_str());
        return 1;
      }
      logf("TEST   GSA anisette OK: mid=%s rinfo=%s",
           [(NSString*)ani[@"mid"] UTF8String],
           [(NSString*)ani[@"X-Apple-I-MD-RINFO"] UTF8String]);
      NSDictionary* st = state.get_store_amd(false, &err);
      if (!st) {
        logf("TEST   Store AMD FAILED: %s", err.c_str());
        return 1;
      }
      logf("TEST   Store AMD OK: amdM=%zu",
           static_cast<size_t>([(NSString*)st[@"X-Apple-AMD-M"] length]));
      NSDictionary* kb = state.get_kbsync(123456789ULL, "", &err);
      if (!kb) {
        logf("TEST   KBSYNC FAILED: %s", err.c_str());
        return 1;
      }
      logf("TEST   KBSYNC OK (b64=%lu chars)", static_cast<unsigned long>([(NSString*)kb[@"kbsync"] length]));
      std::vector<uint8_t> sample = {'h', 'e', 'l', 'l', 'o'};
      std::vector<uint8_t> sig;
      if (!state.mescal_sign(sample, sig, &err)) {
        logf("TEST   SAP-200 mescal FAILED: %s", err.c_str());
        return 1;
      }
      logf("TEST   SAP-200 mescal OK (sig=%zu bytes)", sig.size());
      return 0;
    }

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
      logf("FATAL  socket failed: errno=%d", errno);
      return 1;
    }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(srv, reinterpret_cast<struct sockaddr*>(&sin), sizeof(sin)) != 0) {
      logf("FATAL  bind 127.0.0.1:%u failed: errno=%d", port, errno);
      close(srv);
      return 1;
    }
    if (listen(srv, 64) != 0) {
      logf("FATAL  listen failed: errno=%d", errno);
      close(srv);
      return 1;
    }
    logf("READY  listening on http://127.0.0.1:%u", port);

    static const char* const selftest = idroid_jbpath("/usr/libexec/idroid-auth-selftest");
    if (access(idroid_jbpath("/tmp/.run-auth-selftest"), F_OK) == 0 && access(selftest, X_OK) == 0) {
      pthread_t st_th;
      if (pthread_create(&st_th, nullptr, [](void*) -> void* {
            sleep(12);
            pid_t pid = fork();
            if (pid == 0) {
              execl(selftest, "idroid-auth-selftest", nullptr);
              _exit(127);
            }
            return nullptr;
          }, nullptr) == 0) {
        pthread_detach(st_th);
      }
    }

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
    logf("STOP   idroid-anisetted exiting");
    return 0;
  }
}
