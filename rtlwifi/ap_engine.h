// SPDX-License-Identifier: GPL-2.0-only
// WLAN Direct group owner on the RTL8812CU through devourer: a WPA2-PSK
// access point for the Mutual Transfer Alliance send direction: beacon,
// probe/auth/assoc answers, the 4-way handshake, software CCMP, and an
// in-daemon DHCP/ARP/ICMP responder with the remaining IP traffic bridged to
// a TAP adapter so the Windows stack can run TCP with the joining phone.
#pragma once
#include <array>
#include <cstdint>
#include <memory>
#include <string>

class IRadio;
class Logger;

namespace rtlwifi {

struct ApConfig {
  std::string ssid;
  std::string passphrase;
  std::string psk_hex;
  std::string tap;
  std::string bssid;
  uint8_t channel = 6;
  uint8_t ip[4] = {192, 168, 99, 1};
  uint8_t lease_ip[4] = {192, 168, 99, 2};
  uint8_t beacon_tu = 25;
  bool have_bssid = false;
  std::array<uint8_t, 6> bssid_bytes{};
};

bool load_ap_config(const std::string& path, ApConfig& out, std::string& error);

// Runs the access point until the process is asked to stop. Returns 0 after a
// clean stop (beacon stopped), non-zero on a configuration or beacon failure.
int run_ap(IRadio& radio, const std::string& ap_conf,
           std::shared_ptr<Logger> logger);

}  // namespace rtlwifi
