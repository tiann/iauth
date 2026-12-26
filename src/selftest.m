// SPDX-License-Identifier: GPL-3.0-or-later
// Self-test probe run inside booted iOS to verify:
// 1. idroid-anisetted live GSA Anisette & SAP-200 Mescal signing on 127.0.0.1:6969
//    and idroid-fairplayd status on 127.0.0.1:6968
// 2. AKAnisetteProvisioningController end-to-end through akd without -43004/-8004
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>

@interface AKAnisetteProvisioningController : NSObject
- (id)anisetteDataWithError:(NSError **)error;
@end

static int g_failures = 0;

static void sync_get(FILE *fp, NSString *urlStr) {
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);
  NSURL *u = [NSURL URLWithString:urlStr];
  [[[NSURLSession sharedSession] dataTaskWithURL:u completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
    long st = [r isKindOfClass:[NSHTTPURLResponse class]] ? (long)[(NSHTTPURLResponse *)r statusCode] : 0;
    // Never log response bodies: anisette/health payloads contain auth
    // tokens and device identifiers (zero-PII invariant).
    if (st != 200 || e) g_failures++;
    fprintf(fp, "[selftest] GET %s -> HTTP %ld bytes=%lu err=%s\n",
            urlStr.UTF8String, st, (unsigned long)d.length,
            e ? e.localizedDescription.UTF8String : "nil");
    fflush(fp);
    dispatch_semaphore_signal(sem);
  }] resume];
  if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 25 * NSEC_PER_SEC)) != 0) {
    g_failures++;
    fprintf(fp, "[selftest] GET %s -> TIMEOUT\n", urlStr.UTF8String);
    fflush(fp);
  }
}

static void sync_post_sap(FILE *fp) {
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);
  NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"http://127.0.0.1:6969/v1/mescal-sign"]];
  req.HTTPMethod = @"POST";
  [req setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];
  req.HTTPBody = [@"test-storefront-payload" dataUsingEncoding:NSUTF8StringEncoding];
  [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
    long st = [r isKindOfClass:[NSHTTPURLResponse class]] ? (long)[(NSHTTPURLResponse *)r statusCode] : 0;
    if (st != 200 || e) g_failures++;
    fprintf(fp, "[selftest] POST /v1/mescal-sign -> HTTP %ld sig_bytes=%lu err=%s\n",
            st, (unsigned long)d.length, e ? e.localizedDescription.UTF8String : "nil");
    fflush(fp);
    dispatch_semaphore_signal(sem);
  }] resume];
  if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 25 * NSEC_PER_SEC)) != 0) {
    g_failures++;
    fprintf(fp, "[selftest] POST /v1/mescal-sign -> TIMEOUT\n");
    fflush(fp);
  }
}

int main(void) {
  @autoreleasepool {
    int log_fd = open("/var/jb/tmp/auth-selftest.log",
                      O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    FILE *fp = (log_fd >= 0) ? fdopen(log_fd, "a") : stderr;
    if (!fp) fp = stderr;
    fprintf(fp, "[selftest] start pid=%d\n", getpid());
    fflush(fp);

    sync_get(fp, @"http://127.0.0.1:6969/health");
    sync_get(fp, @"http://127.0.0.1:6969/v1/anisette");
    sync_get(fp, @"http://127.0.0.1:6969/store");
    sync_get(fp, @"http://127.0.0.1:6969/v1/kbsync?dsid=123456789");
    sync_get(fp, @"http://127.0.0.1:6968/v1/fairplay/status");
    sync_post_sap(fp);

    void *h = dlopen("/System/Library/PrivateFrameworks/AuthKit.framework/AuthKit", RTLD_NOW);
    if (!h) {
      fprintf(fp, "[selftest] dlopen AuthKit failed: %s\n", dlerror());
    } else {
      Class cls = NSClassFromString(@"AKAnisetteProvisioningController");
      AKAnisetteProvisioningController *ctrl = [[cls alloc] init];
      NSError *err = nil;
      id data = [ctrl anisetteDataWithError:&err];
      if (!data || err) g_failures++;
      fprintf(fp, "[selftest] AKAnisetteProvisioningController -> data=%s err=%s\n",
              data ? "present" : "(null)",
              err ? [[err description] UTF8String] : "(nil)");
    }
    fprintf(fp, "[selftest] done failures=%d\n", g_failures);
    fflush(fp);
    if (fp != stderr) fclose(fp);
  }
  return g_failures ? 1 : 0;
}
