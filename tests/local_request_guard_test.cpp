// SPDX-License-Identifier: GPL-3.0-or-later
#include <cstdio>
#include <string>

#include "../src/local_request_guard.h"

static int failures = 0;

static void check(bool want, const std::string& headers) {
  const std::string head = "GET /store/erase HTTP/1.1\r\n" + headers;
  if (idroid::is_local_client_request(head) != want) {
    std::printf("expected %s: %s\n", want ? "allowed" : "rejected", headers.c_str());
    ++failures;
  }
}

int main() {
  // AuthCompat, iAuth, the self-test, curl, and `adb forward`
  check(true, "Host: 127.0.0.1:6969\r\nContent-Length: 0\r\n\r\n");
  check(true, "Host: localhost:7000\r\nUser-Agent: curl/8\r\n\r\n");
  check(true, "\r\n");
  // typed into the address bar
  check(true, "Host: 127.0.0.1:6969\r\nSec-Fetch-Site: none\r\n\r\n");
  // web pages
  check(false, "Host: 127.0.0.1:6969\r\nOrigin: http://evil.example\r\n\r\n");
  check(false, "Host: 127.0.0.1:6969\r\norigin: null\r\n\r\n");
  check(false, "Host: 127.0.0.1:6969\r\nSec-Fetch-Site: cross-site\r\n\r\n");
  // DNS rebinding
  check(false, "Host: evil.example:6969\r\n\r\n");
  check(false, "Host: 127.0.0.1.evil.example\r\n\r\n");
  return failures == 0 ? 0 : 1;
}
