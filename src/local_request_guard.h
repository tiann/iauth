// SPDX-License-Identifier: GPL-3.0-or-later
// The daemons listen on loopback without a password, which a web page open on
// the device can reach too. Tell the package's own clients apart from a browser.
#pragma once

#include <string_view>

namespace idroid {

inline bool ascii_iequals(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (size_t i = 0; i < a.size(); ++i) {
    char x = a[i], y = b[i];
    if (x >= 'A' && x <= 'Z') x = static_cast<char>(x - 'A' + 'a');
    if (y >= 'A' && y <= 'Z') y = static_cast<char>(y - 'A' + 'a');
    if (x != y) return false;
  }
  return true;
}

inline std::string_view trim_ows(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
  return s;
}

// Any port is fine, so that `adb forward` keeps working.
inline bool is_loopback_host(std::string_view host) {
  const size_t colon = host.rfind(':');
  if (colon != std::string_view::npos) host = host.substr(0, colon);
  return host == "127.0.0.1" || ascii_iequals(host, "localhost");
}

// `head` is the request line and the headers. Rejects requests that
// - carry Origin (cross-origin fetch and form posts),
// - carry a Sec-Fetch-Site other than "none" (images, scripts, links), or
// - name another Host (DNS rebinding).
inline bool is_local_client_request(std::string_view head) {
  size_t pos = head.find("\r\n");  // skip the request line
  while (pos != std::string_view::npos) {
    pos += 2;
    const size_t end = head.find("\r\n", pos);
    const std::string_view line =
        head.substr(pos, end == std::string_view::npos ? end : end - pos);
    pos = end;
    const size_t colon = line.find(':');
    if (colon == std::string_view::npos) continue;
    const std::string_view name = line.substr(0, colon);
    const std::string_view value = trim_ows(line.substr(colon + 1));
    if (ascii_iequals(name, "origin")) return false;
    if (ascii_iequals(name, "sec-fetch-site") && !ascii_iequals(value, "none")) return false;
    if (ascii_iequals(name, "host") && !is_loopback_host(value)) return false;
  }
  return true;
}

}  // namespace idroid
