// SPDX-License-Identifier: GPL-3.0-or-later
//
// Hooks on C functions, part of AuthCompat.dylib:
//   1. Keychain akpu/SecAccessControl -> cku remap (auth & store processes)
//   2. FairPlay Mach/XPC lookup short-circuit (store processes, since fairplayd.H2 is disabled)
//
// These were DYLD_INTERPOSE tuples. dyld collects those only from the images a process is
// launched with, and iDroid's SystemHook-idroid.dylib brings tweaks in with dlopen, so they
// would never take effect. ElleKit, which loads this dylib, also provides MSHookFunction.
//
// Only the processes listed below are patched.

#include "function_hooks.h"
#include "jbroot.h"

#import <CoreFoundation/CoreFoundation.h>
#import <Security/Security.h>
#include <dlfcn.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

extern "C" {
int bootstrap_look_up(uint32_t bp, const char *service_name, uint32_t *sp);
int bootstrap_look_up2(uint32_t bp, const char *service_name, uint32_t *sp, pid_t target_pid, uint64_t flags);
void *xpc_connection_create_mach_service(const char *name, void *targetq, uint64_t flags);
void *xpc_connection_create(const char *name, void *targetq);
void *xpc_endpoint_create(void *connection);
void *xpc_connection_create_from_endpoint(void *endpoint);
void xpc_connection_set_target_queue(void *connection, void *targetq);
void xpc_connection_set_event_handler(void *connection, void (^handler)(void *event));
void xpc_connection_cancel(void *connection);
void xpc_connection_resume(void *connection);
void xpc_release(void *object);
}

static __thread int t_in_sec_item = 0;
static __thread int t_in_fp_xpc = 0;

static OSStatus (*orig_SecItemAdd)(CFDictionaryRef, CFTypeRef *) = NULL;
static OSStatus (*orig_SecItemUpdate)(CFDictionaryRef, CFDictionaryRef) = NULL;
static int (*orig_bootstrap_look_up)(uint32_t, const char *, uint32_t *) = NULL;
static int (*orig_bootstrap_look_up2)(uint32_t, const char *, uint32_t *, pid_t, uint64_t) = NULL;
static void *(*orig_xpc_create_mach)(const char *, void *, uint64_t) = NULL;

static bool is_fairplay_service_name(const char *name) {
  if (!name) return false;
  return strncmp(name, "com.apple.fairplayd", 19) == 0 ||
         strncmp(name, "com.apple.fpsd", 14) == 0;
}

// --- Keychain akpu -> cku ---

static CFDictionaryRef adjust_kc_dict(CFDictionaryRef dict) {
  if (!dict || CFGetTypeID(dict) != CFDictionaryGetTypeID()) return NULL;
  CFTypeRef ac = CFDictionaryGetValue(dict, kSecAttrAccessControl);
  CFTypeRef acc = CFDictionaryGetValue(dict, kSecAttrAccessible);
  bool need = false;
  if (ac != NULL) {
    need = true;
  } else if (acc != NULL && CFGetTypeID(acc) == CFStringGetTypeID() &&
             CFEqual(acc, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly)) {
    need = true;
  }
  if (!need) return NULL;
  CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, dict);
  if (!copy) return NULL;
  if (ac != NULL) CFDictionaryRemoveValue(copy, kSecAttrAccessControl);
  CFDictionarySetValue(copy, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
  return copy;
}

static OSStatus hook_SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result) {
  CFDictionaryRef adj = t_in_sec_item == 0 ? adjust_kc_dict(attributes) : NULL;
  if (!adj) return orig_SecItemAdd(attributes, result);
  t_in_sec_item++;
  OSStatus st = orig_SecItemAdd(adj, result);
  t_in_sec_item--;
  CFRelease(adj);
  return st;
}

static OSStatus hook_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attrs) {
  CFDictionaryRef adjQ = t_in_sec_item == 0 ? adjust_kc_dict(query) : NULL;
  CFDictionaryRef adjA = t_in_sec_item == 0 ? adjust_kc_dict(attrs) : NULL;
  if (!adjQ && !adjA) return orig_SecItemUpdate(query, attrs);
  t_in_sec_item++;
  OSStatus st = orig_SecItemUpdate(adjQ ? adjQ : query, adjA ? adjA : attrs);
  t_in_sec_item--;
  if (adjQ) CFRelease(adjQ);
  if (adjA) CFRelease(adjA);
  return st;
}

// --- FairPlay IPC short-circuit (fairplayd.H2 is disabled on iDroid) ---

static int hook_bootstrap_look_up(uint32_t bp, const char *service_name, uint32_t *sp) {
  if (is_fairplay_service_name(service_name)) {
    if (sp) *sp = 0;
    return 1102;  // BOOTSTRAP_UNKNOWN_SERVICE
  }
  return orig_bootstrap_look_up(bp, service_name, sp);
}

static int hook_bootstrap_look_up2(uint32_t bp, const char *service_name, uint32_t *sp,
                                   pid_t target_pid, uint64_t flags) {
  if (is_fairplay_service_name(service_name)) {
    if (sp) *sp = 0;
    return 1102;  // BOOTSTRAP_UNKNOWN_SERVICE
  }
  return orig_bootstrap_look_up2(bp, service_name, sp, target_pid, flags);
}

static void *hook_xpc_create_mach(const char *name, void *targetq, uint64_t flags) {
  if (t_in_fp_xpc == 0 && is_fairplay_service_name(name)) {
    t_in_fp_xpc++;
    void *client = NULL;
    void *listener = xpc_connection_create(NULL, NULL);
    if (listener) {
      void *ep = xpc_endpoint_create(listener);
      if (ep) {
        client = xpc_connection_create_from_endpoint(ep);
        if (client && targetq) xpc_connection_set_target_queue(client, targetq);
        xpc_release(ep);
      }
      xpc_connection_set_event_handler(listener, ^(void *) {});
      xpc_connection_cancel(listener);
      xpc_connection_resume(listener);
      xpc_release(listener);
    }
    t_in_fp_xpc--;
    if (client) return client;
  }
  return orig_xpc_create_mach(name, targetq, flags);
}

// --- Installation ---

typedef void (*ms_hook_function_t)(void *symbol, void *replacement, void **original);

// Looked up at run time: ElleKit's install name differs between the two bootstraps, and
// without it the Objective-C hooks still work.
static ms_hook_function_t find_ms_hook_function(void) {
  void *fn = dlsym(RTLD_DEFAULT, "MSHookFunction");
  if (!fn) {
    void *lib = dlopen(idroid_jbpath("/usr/lib/libellekit.dylib"), RTLD_NOW);
    if (lib) fn = dlsym(lib, "MSHookFunction");
  }
  return (ms_hook_function_t)fn;
}

static bool in_list(const char *name, const char *const *list, size_t count) {
  for (size_t i = 0; i < count; ++i) {
    if (strcmp(name, list[i]) == 0) return true;
  }
  return false;
}

int install_function_hooks(const char *process) {
  static const char *const kKeychainProcs[] = {
      "akd", "accountsd", "appleaccountd", "cdpd", "cloudd", "apsd",
      "ind", "identityservicesd", "familycircled", "Preferences",
      "AppStore", "appstored", "amsaccountsd", "itunesstored", "amsengagementd",
      "storekitd", "jetpackassetd", "MobileStore", "Setup", "PurpleBuddy",
      "AuthKitUIService", "AuthenticationServicesUI", "AuthorizationPromptService",
  };
  static const char *const kStoreProcs[] = {
      "AppStore", "appstored", "amsaccountsd", "itunesstored", "amsengagementd",
      "storekitd", "jetpackassetd", "MobileStore", "Weather", "weatherd",
      "WeatherWidget", "Stocks", "Music", "accountsd",
  };
  const bool keychain =
      in_list(process, kKeychainProcs, sizeof(kKeychainProcs) / sizeof(kKeychainProcs[0]));
  const bool store = in_list(process, kStoreProcs, sizeof(kStoreProcs) / sizeof(kStoreProcs[0]));
  if (!keychain && !store) return 0;

  ms_hook_function_t hook = find_ms_hook_function();
  if (!hook) return -1;

  int installed = 0;
  // ElleKit stores the original before it patches the function, so a call from another
  // thread never finds it empty.
  auto add = [&](void *symbol, void *replacement, void **original) {
    hook(symbol, replacement, original);
    if (*original) ++installed;
  };
  if (keychain) {
    add((void *)&SecItemAdd, (void *)&hook_SecItemAdd, (void **)&orig_SecItemAdd);
    add((void *)&SecItemUpdate, (void *)&hook_SecItemUpdate, (void **)&orig_SecItemUpdate);
  }
  if (store) {
    add((void *)&bootstrap_look_up, (void *)&hook_bootstrap_look_up,
        (void **)&orig_bootstrap_look_up);
    add((void *)&bootstrap_look_up2, (void *)&hook_bootstrap_look_up2,
        (void **)&orig_bootstrap_look_up2);
    add((void *)&xpc_connection_create_mach_service, (void *)&hook_xpc_create_mach,
        (void **)&orig_xpc_create_mach);
  }
  return installed;
}
