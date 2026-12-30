// SPDX-License-Identifier: GPL-2.0-only
// Wi-Fi station on the RTL8812CU through devourer: Wi-Fi scanning, WPA2-PSK
// join (devourer's src/sta core), host CCMP and the TAP bridge Windows uses.
// Also serves the Wi-Fi page's scan while the daemon is in AWDL mode.
#pragma once
#include <cstdint>
#include <memory>
#include <string>

struct Packet;
class IRadio;
class Logger;

namespace rtlwifi {

struct StaConfig {
  std::string ssid;
  std::string passphrase;
  std::string psk_hex;
  std::string tap;
  std::string bssid;
  uint8_t channel = 0;
  bool open = false;
  bool have_bssid = false;
  uint8_t bssid_bytes[6] = {};
};

bool load_sta_config(const std::string& path, StaConfig& out, std::string& error);

// Starts the reader of the service's stdin commands (scan / rejoin / quit).
void start_stdin_thread();

// Runs the station until the process is asked to stop. Owns the RX loop and
// the TAP adapter. Returns 0 after a clean stop.
int run_station(IRadio& radio, const std::string& sta_conf,
                std::shared_ptr<Logger> logger);

// Wi-Fi scan requests from the service (stdin).
bool take_scan_request(std::string& ssid_hex);
bool take_rejoin_request();
bool scan_requested();

// AWDL mode: returns true when the frame was consumed by a running scan. Call
// this first in the RX callback, before the AWDL forwarding.
bool scan_rx(const Packet& packet);
// Runs a full scan on the pipe thread and restores the AWDL channel.
void run_awdl_scan(IRadio& radio, uint8_t restore_channel,
                   uint8_t restore_width_mhz, const std::string& ssid_hex,
                   std::shared_ptr<Logger> logger);

}  // namespace rtlwifi
