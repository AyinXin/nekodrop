// SPDX-License-Identifier: GPL-2.0-only
// The Wi-Fi station on the RTL8812CU through devourer. The protocol core is
// devourer's src/sta (scan table, WPA2 supplicant, CCMP); this file owns the
// Windows glue: TAP, the radio loop, the service's events/commands.
#include "wifi_engine.h"
#include "win_crypto.h"
#include "tap.h"
#include "logger.h"
#include "IRadio.h"
#include "DeviceConfig.h"
#include "RxPacket.h"
#include "RadiotapBuilder.h"
#include "SelectedChannel.h"
#include "SignalStop.h"
// devourer's sta headers are written against GCC/Clang; MSVC flags a few of
// their constant-mask casts (C4310) and an unused parameter (C4100) as
// warnings, and the radio target builds with /W4 /WX. Suppress those for the
// includes only: this file's own code stays fully warned.
#pragma warning(push)
#pragma warning(disable : 4100 4310 4244 4245 4267 4365 4018 4389 4127)
#include "sta/BssTable.h"
#include "sta/Ccmp.h"
#include "sta/StationSm.h"
#pragma warning(pop)

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <iterator>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

namespace rtlwifi {
namespace {

using devourer::sta::BssEntry;
using devourer::sta::BssInfo;
using devourer::sta::BssTable;
using devourer::sta::StationSm;

constexpr uint8_t kScanChannels[] = {
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    36, 40, 44, 48, 52, 56, 60, 64,
    100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
    149, 153, 157, 161, 165};
constexpr size_t kScanChannelCount = sizeof(kScanChannels) / sizeof(kScanChannels[0]);
constexpr uint32_t kScanDwellMs = 110;
constexpr uint32_t kRetuneGuardMs = 70;
constexpr uint32_t kJoinBackoffMs = 1000;

std::mutex g_mu;
WinCrypto g_crypto;
StationSm g_sm;
BssTable g_bss;
devourer::sta::DupDetector g_dup;
devourer::sta::SeqCounter g_data_seq;
devourer::sta::CcmpReplay g_rx_replay;
devourer::sta::CcmpReplay g_group_replay;
uint64_t g_tx_pn = 1;
uint32_t g_ptk_gen = 0, g_gtk_gen = 0;
std::array<uint8_t, 6> g_own{};
std::string g_ssid, g_psk;
bool g_open = false;
std::array<uint8_t, 6> g_want_bssid{};
bool g_have_want_bssid = false;
std::deque<std::vector<uint8_t>> g_out;
std::vector<uint8_t> g_rt, g_rt_ack;
std::atomic<uint8_t> g_tuned{0};
std::atomic<uint32_t> g_retune_ms{0};
TapAdapter g_tap;
std::atomic<bool> g_tap_stop{false};

uint32_t g_scan_switch_ms = 0;
uint32_t g_last_probe_ms = 0;
size_t g_scan_idx = 0;
std::atomic<bool> g_sta_scan_active{false};
uint32_t g_sta_scan_until = 0;
bool g_sta_scan_report = false;
uint32_t g_next_join_ms = 0;
uint32_t g_prev_state = 0xff;
bool g_armed = false;
std::array<uint8_t, 6> g_armed_bssid{};

struct ScanBss {
  std::array<uint8_t, 6> bssid{};
  std::string ssid;
  uint8_t channel = 0;
  int8_t dbm = -128;
  std::string security;
  uint32_t seen = 0;
};
std::mutex g_awdl_scan_mu;
std::atomic<bool> g_awdl_scan_active{false};
std::atomic<uint8_t> g_awdl_scan_chan{0};
std::vector<ScanBss> g_awdl_scan_bss;

std::mutex g_req_mu;
std::optional<std::string> g_scan_req;
bool g_rejoin_req = false;

uint32_t now_ms() {
  using namespace std::chrono;
  static const auto t0 = steady_clock::now();
  return (uint32_t)duration_cast<milliseconds>(steady_clock::now() - t0).count();
}

int8_t rssi_dbm(uint8_t raw) {
  if (raw == 0) return -128;
  const int dbm = (int)raw - 110;
  return (int8_t)(dbm < -128 ? -128 : (dbm > 127 ? 127 : dbm));
}

ChannelWidth_t width_of(uint8_t mhz) {
  switch (mhz) {
    case 40: return CHANNEL_WIDTH_40;
    case 80: return CHANNEL_WIDTH_80;
    default: return CHANNEL_WIDTH_20;
  }
}

std::string mac_text(const uint8_t m[6]) {
  char b[20];
  std::snprintf(b, sizeof b, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
  return b;
}

std::string hex_text(const std::string& s) {
  static const char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(s.size() * 2);
  for (unsigned char c : s) { out.push_back(kHex[c >> 4]); out.push_back(kHex[c & 15]); }
  return out;
}

std::string security_of(const BssInfo& b) {
  if (b.has_rsn && b.rsn.valid) {
    const uint32_t m = b.rsn.akm_mask;
    const bool psk = (m & ((1u << 2) | (1u << 6))) != 0;
    const bool sae = (m & (1u << 8)) != 0;
    const bool owe = (m & (1u << 18)) != 0;
    const bool dot1x = (m & ((1u << 1) | (1u << 5))) != 0;
    if (psk && sae) return "wpa2/3-psk";
    if (sae) return "wpa3-sae";
    if (psk) return "wpa2-psk";
    if (dot1x) return "802.1x";
    if (owe) return "owe";
    return "rsn";
  }
  return b.privacy ? "wep" : "open";
}

const char* wifi_state_name(StationSm::State s) {
  switch (s) {
    case StationSm::State::Idle: return "idle";
    case StationSm::State::Authenticating: return "authenticating";
    case StationSm::State::Associating: return "associating";
    case StationSm::State::FourWay: return "4-way handshake";
    case StationSm::State::Connected: return "connected";
    case StationSm::State::Failed: return "failed";
    default: return "idle";
  }
}

bool enqueue_mpdu(std::vector<uint8_t>&& mpdu) {
  if (mpdu.size() < 10) return false;
  const bool unicast = (mpdu[4] & 0x01) == 0;
  const std::vector<uint8_t>& rt = (unicast && !g_rt_ack.empty()) ? g_rt_ack : g_rt;
  std::vector<uint8_t> f;
  f.reserve(rt.size() + mpdu.size());
  f.insert(f.end(), rt.begin(), rt.end());
  f.insert(f.end(), mpdu.begin(), mpdu.end());
  if (g_out.size() >= 256) return false;
  g_out.push_back(std::move(f));
  return true;
}

bool probe_locked(uint8_t chan) {
  std::vector<uint8_t> m = devourer::sta::build_probe_req(g_own.data(), g_ssid, chan, chan > 14);
  if (m.empty()) return false;
  devourer::sta::assign_seq(m, g_data_seq.next());
  return enqueue_mpdu(std::move(m));
}

bool air_msdu(const uint8_t* msdu, size_t len, const uint8_t da[6],
              const uint8_t* tk, bool from_host) {
  (void)from_host;
  const bool protect = g_sm.security() != StationSm::Security::Open;
  if (!tk && protect) tk = g_sm.supplicant().tk();
  std::vector<uint8_t> hdr = devourer::sta::data_hdr_to_ds(
      g_sm.bssid(), g_own.data(), da, protect, g_data_seq.next());
  if (!protect) {
    hdr.insert(hdr.end(), msdu, msdu + len);
    return enqueue_mpdu(std::move(hdr));
  }
  const size_t cap = devourer::sta::ccmp_encrypted_len(hdr.size(), len);
  if (cap == 0) return false;
  std::vector<uint8_t> f(cap);
  const size_t n = devourer::sta::ccmp_encrypt(g_crypto, tk, hdr.data(), hdr.size(),
                                               g_own.data(), g_tx_pn, 0, msdu, len,
                                               f.data(), f.size());
  if (n == 0) return false;
  g_tx_pn++;
  f.resize(n);
  return enqueue_mpdu(std::move(f));
}

void note_keys() {
  const devourer::sta::Supplicant& sup = g_sm.supplicant();
  if (sup.ptk_valid() && sup.ptk_generation() != g_ptk_gen) {
    g_ptk_gen = sup.ptk_generation();
    g_tx_pn = 1;
    g_rx_replay.reset();
  }
  if (sup.gtk_valid() && sup.gtk_generation() != g_gtk_gen) {
    g_gtk_gen = sup.gtk_generation();
    g_group_replay.seed(sup.gtk_rsc());
  }
}

void tap_up(const uint8_t* da, const uint8_t* sa, const uint8_t* msdu, size_t len) {
  uint8_t eth[2048];
  const size_t n = devourer::sta::msdu_to_eth(da, sa, msdu, len, eth, sizeof eth);
  if (n == 0) return;
  g_tap.write(eth, n);
}

void tap_down_one(const uint8_t* eth, size_t len) {
  uint8_t msdu[2048], da[6], sa[6];
  const size_t m = devourer::sta::eth_to_msdu(eth, len, msdu, sizeof msdu, da, sa);
  if (m == 0 || !g_sm.connected()) return;
  if (std::memcmp(sa, g_own.data(), 6) != 0) return;
  air_msdu(msdu, m, da, nullptr, true);
}

void rx_frame(const uint8_t* mpdu, size_t len, int8_t rssi, uint32_t now) {
  std::lock_guard<std::mutex> l(g_mu);
  if (len < 24) return;
  if (mpdu[0] == devourer::sta::kFcBeacon || mpdu[0] == devourer::sta::kFcProbeResp) {
    uint8_t rx_chan = g_tuned.load();
    if ((uint32_t)(now - g_retune_ms.load()) < kRetuneGuardMs) rx_chan = 0;
    BssInfo ds;
    const bool usable = rx_chan != 0 ||
        (devourer::sta::parse_beacon(mpdu, len, &ds) && ds.channel != 0);
    if (usable) g_bss.observe(mpdu, len, rssi, rx_chan, now);
  }
  const StationSm::State before = g_sm.state();
  g_sm.on_rx(mpdu, len, now);
  if (before == StationSm::State::Associating &&
      g_sm.state() != StationSm::State::Associating &&
      g_sm.state() != StationSm::State::Failed) {
    probe_locked(g_sm.channel() ? g_sm.channel() : g_tuned.load());
  }
  if (before != StationSm::State::Connected && g_sm.connected()) g_dup.reset();
  if (g_sm.connected()) note_keys();
  if (!g_sm.connected()) return;

  const uint8_t fc0 = mpdu[0], fc1 = mpdu[1];
  if (fc0 != devourer::sta::kFcData && !devourer::sta::is_qos_data(fc0)) return;
  if (!(fc1 & devourer::sta::kFcFromDs) || (fc1 & devourer::sta::kFcToDs)) return;
  if (std::memcmp(mpdu + 10, g_sm.bssid(), 6) != 0) return;
  const bool to_us = std::memcmp(mpdu + 4, g_own.data(), 6) == 0;
  const bool group = (mpdu[4] & 0x01) != 0;
  if (!to_us && !group) return;
  if ((fc1 & devourer::sta::kFcMoreFrag) || (mpdu[22] & 0x0f)) return;
  const size_t hlen = devourer::sta::data_hdr_len(fc0, fc1);
  if (len < hlen) return;
  if (devourer::sta::is_qos_data(fc0) && (mpdu[24] & 0x80)) return;
  const uint8_t* da = devourer::sta::data_da(mpdu, fc1);
  const uint8_t* sa = devourer::sta::data_sa(mpdu, fc1);
  const int tid = devourer::sta::is_qos_data(fc0) ? (mpdu[24] & 0x0f)
                                                  : devourer::sta::CcmpReplay::kNonQosTid;
  if (!group && g_dup.is_duplicate((fc1 & devourer::sta::kFcRetry) != 0,
                                   (uint16_t)(mpdu[22] | (mpdu[23] << 8)), tid))
    return;
  if (!(fc1 & devourer::sta::kFcProtected)) {
    if (g_sm.security() != StationSm::Security::Open) return;
    if (len > hlen) tap_up(da, sa, mpdu + hlen, len - hlen);
    return;
  }
  if (g_sm.security() == StationSm::Security::Open) return;
  const size_t plain_cap = devourer::sta::ccmp_decrypted_len(len, hlen);
  if (plain_cap == 0) return;
  const uint8_t key_id = devourer::sta::ccmp_key_id(mpdu + hlen);
  const devourer::sta::Supplicant& sup = g_sm.supplicant();
  const bool pairwise = key_id == 0;
  const uint8_t* tk = pairwise ? sup.tk() : sup.gtk();
  if (!pairwise && (!sup.gtk_valid() || key_id != sup.gtk_key_id())) return;
  std::vector<uint8_t> plain(plain_cap);
  size_t plain_len = 0;
  uint64_t pn = 0;
  if (!devourer::sta::ccmp_decrypt(g_crypto, tk, mpdu, len, hlen, mpdu + 10,
                                   plain.data(), plain.size(), &plain_len, &pn))
    return;
  devourer::sta::CcmpReplay& win = pairwise ? g_rx_replay : g_group_replay;
  if (!win.accept(pn, pairwise ? tid : devourer::sta::CcmpReplay::kNonQosTid)) return;
  const bool is_eapol_key = plain_len >= 8 &&
      devourer::sta::is_ethertype_snap(plain.data(), plain_len) &&
      plain[6] == 0x88 && plain[7] == 0x8e &&
      devourer::sta::eapol_is_key(plain.data() + devourer::sta::kLlcSnapLen,
                                  plain_len - devourer::sta::kLlcSnapLen);
  if (is_eapol_key && (!to_us || !pairwise)) return;
  uint8_t tk_in[16];
  if (pairwise) std::memcpy(tk_in, tk, 16);
  std::vector<uint8_t> reply;
  if (to_us && pairwise &&
      g_sm.on_decrypted_msdu(plain.data(), plain_len, now, &reply)) {
    if (!reply.empty()) {
      std::vector<uint8_t> out;
      devourer::sta::append_llc_snap(out, 0x888e);
      out.insert(out.end(), reply.begin(), reply.end());
      air_msdu(out.data(), out.size(), g_sm.bssid(), tk_in, false);
    }
    note_keys();
    devourer::sta::secure_wipe(tk_in, sizeof tk_in);
    return;
  }
  if (pairwise) devourer::sta::secure_wipe(tk_in, sizeof tk_in);
  tap_up(da, sa, plain.data(), plain_len);
}

void on_rx(const Packet& p) {
  size_t len = p.Data.size();
  if (p.RxAtrib.fcs_present) len = len >= 4 ? len - 4 : 0;
  if (p.RxAtrib.crc_err || len < 24) return;
  try {
    rx_frame(p.Data.data(), len, rssi_dbm(p.RxAtrib.rssi[0]), now_ms());
  } catch (...) {
  }
}

void tap_loop() {
  std::vector<uint8_t> frame;
  while (!g_tap_stop.load()) {
    frame.clear();
    g_tap.read(frame, 200);
    if (frame.empty()) continue;
    std::lock_guard<std::mutex> l(g_mu);
    tap_down_one(frame.data(), frame.size());
  }
}

void tune(IRadio& radio, uint8_t ch) {
  if (!ch || g_tuned.load() == ch) return;
  radio.SetMonitorChannel(SelectedChannel{ch, 0, CHANNEL_WIDTH_20});
  g_tuned.store(ch);
  g_retune_ms.store(now_ms());
}

// THE STATION IDENTITY IS ARMED OUTSIDE g_mu. IRadio control calls wait for
// the RX callback to return, and the callback (on_rx) takes g_mu - a control
// call under g_mu would deadlock against its own RX thread. So the loop picks
// the BSS under the lock, arms here on the main thread (with retries), and
// joins on a later pass once the arm is in. g_armed / the pending-arm state
// below are main-thread-only.
bool g_have_pending_arm = false;
std::array<uint8_t, 6> g_pending_arm{};
int g_arm_tries = 0;
uint32_t g_next_arm_ms = 0;
bool g_join_ready = false;
std::array<uint8_t, 6> g_join_bss{};
uint32_t g_join_channel = 0;

uint8_t next_scan_channel(uint32_t now) {
  if ((uint32_t)(now - g_scan_switch_ms) >= kScanDwellMs) {
    g_scan_switch_ms = now;
    g_scan_idx = (g_scan_idx + 1) % kScanChannelCount;
  }
  return kScanChannels[g_scan_idx];
}

uint8_t supervise(uint32_t now) {
  const auto st = g_sm.state();
  if (g_sta_scan_active.load()) {
    if ((int32_t)(now - g_sta_scan_until) >= 0) {
      g_sta_scan_active.store(false);
    } else {
      const uint8_t chan = next_scan_channel(now);
      if ((uint32_t)(now - g_last_probe_ms) >= 150) { probe_locked(chan); g_last_probe_ms = now; }
      return chan;
    }
  }
  if (st != StationSm::State::Idle && st != StationSm::State::Failed)
    return g_sm.channel() ? g_sm.channel() : g_tuned.load();
  // The main thread armed the identity for this BSS: join it now.
  if (g_join_ready) {
    const BssEntry* e = g_bss.find(g_join_bss.data());
    const bool usable = e && e->info.ssid == g_ssid &&
                        (g_open || devourer::sta::bss_is_wpa2_psk(e->info));
    if (!usable) {
      g_join_ready = false;
    } else {
      uint8_t snonce[32];
      if (!g_open && !random_bytes(snonce, sizeof snonce)) {
        g_join_ready = false;
        return g_join_channel;
      }
      g_join_ready = false;
      if (g_sm.join(*e, g_open ? nullptr : snonce, now))
        return e->info.channel ? e->info.channel : g_join_channel;
      g_next_join_ms = now + kJoinBackoffMs;
      return g_join_channel;
    }
  }
  if (g_have_pending_arm) return g_join_channel;  // the main thread is arming
  if ((int32_t)(now - g_next_join_ms) < 0) {
    const uint8_t chan = next_scan_channel(now);
    if ((uint32_t)(now - g_last_probe_ms) >= 150) { probe_locked(chan); g_last_probe_ms = now; }
    return chan;
  }
  g_bss.expire(now, 10000);
  const BssEntry* e = nullptr;
  if (g_have_want_bssid) {
    const BssEntry* f = g_bss.find(g_want_bssid.data());
    if (f && f->info.ssid == g_ssid &&
        (g_open || devourer::sta::bss_is_wpa2_psk(f->info)))
      e = f;
  }
  if (!e) e = g_open ? g_bss.select_open(g_ssid) : g_bss.select(g_ssid);
  if (!e) {
    const uint8_t chan = next_scan_channel(now);
    if ((uint32_t)(now - g_last_probe_ms) >= 150) { probe_locked(chan); g_last_probe_ms = now; }
    return chan;
  }
  const uint8_t chan = e->info.channel ? e->info.channel : g_tuned.load();
  // Already armed for this BSS (a re-join): join straight away.
  if (g_armed && std::memcmp(g_armed_bssid.data(), e->info.bssid, 6) == 0) {
    uint8_t snonce[32];
    if (!g_open && !random_bytes(snonce, sizeof snonce)) return chan;
    if (!g_sm.join(*e, g_open ? nullptr : snonce, now)) {
      g_next_join_ms = now + kJoinBackoffMs;
    }
    return chan;
  }
  // A NEW BSS: the main thread arms the identity for it; the join follows on a
  // later pass, once the arm is in - the arm is what makes the card ACK the
  // AP's frames, and an AP acts on an association only once its response ACK
  // is in.
  if (!g_have_pending_arm) {
    g_have_pending_arm = true;
    std::memcpy(g_pending_arm.data(), e->info.bssid, 6);
    g_arm_tries = 0;
    g_next_arm_ms = 0;
    g_join_channel = chan;
  }
  return g_join_channel;
}

unsigned emit_station_bss(Logger& logger) {
  unsigned n = 0;
  for (int i = 0; i < BssTable::capacity(); i++) {
    const BssEntry* e = g_bss.at(i);
    if (!e || e->info.ssid.empty() || e->info.channel == 0) continue;
    const std::string sec = security_of(e->info);
    logger.warn("radio: event: bss {} {} {} {} {}",
                mac_text(e->info.bssid), (int)e->info.channel, (int)e->rssi, sec,
                hex_text(e->info.ssid));
    n++;
  }
  return n;
}

}  // namespace

bool load_sta_config(const std::string& path, StaConfig& out, std::string& error) {
  FILE* f = std::fopen(path.c_str(), "rb");
  if (!f) { error = "cannot open sta.conf"; return false; }
  char line[512];
  while (std::fgets(line, sizeof(line), f)) {
    std::string s(line);
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    const size_t eq = s.find('=');
    if (eq == std::string::npos) continue;
    const std::string k = s.substr(0, eq), v = s.substr(eq + 1);
    if (k == "ssid") out.ssid = v;
    else if (k == "passphrase") out.passphrase = v;
    else if (k == "psk") out.psk_hex = v;
    else if (k == "tap") out.tap = v;
    else if (k == "bssid") out.bssid = v;
    else if (k == "channel") out.channel = (uint8_t)std::atoi(v.c_str());
    else if (k == "open") out.open = v == "1";
  }
  std::fclose(f);
  if (out.ssid.empty()) { error = "sta.conf has no ssid"; return false; }
  if (!out.open && out.passphrase.empty() && out.psk_hex.empty()) {
    error = "sta.conf has no key";
    return false;
  }
  if (!out.bssid.empty()) {
    unsigned m[6];
    char tail = 0;
    if (std::sscanf(out.bssid.c_str(), "%x:%x:%x:%x:%x:%x%c", &m[0], &m[1], &m[2],
                    &m[3], &m[4], &m[5], &tail) != 6)
      return (error = "sta.conf bssid is malformed"), false;
    out.have_bssid = true;
    for (int i = 0; i < 6; i++) out.bssid_bytes[i] = (uint8_t)m[i];
  }
  return true;
}

void start_stdin_thread() {
  std::thread([] {
    char line[512];
    while (std::fgets(line, sizeof(line), stdin)) {
      std::string s(line);
      while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
      if (s.rfind("quit", 0) == 0) { g_devourer_should_stop = true; break; }
      if (s.rfind("rejoin", 0) == 0) {
        std::lock_guard<std::mutex> l(g_req_mu);
        g_rejoin_req = true;
        continue;
      }
      if (s.rfind("scan", 0) == 0) {
        std::string hex;
        size_t p = 4;
        while (p < s.size() && s[p] == ' ') p++;
        if (p < s.size()) hex = s.substr(p);
        std::lock_guard<std::mutex> l(g_req_mu);
        g_scan_req = hex;
        continue;
      }
    }
  }).detach();
}

bool take_scan_request(std::string& ssid_hex) {
  std::lock_guard<std::mutex> l(g_req_mu);
  if (!g_scan_req) return false;
  ssid_hex = *g_scan_req;
  g_scan_req.reset();
  return true;
}

bool take_rejoin_request() {
  std::lock_guard<std::mutex> l(g_req_mu);
  if (!g_rejoin_req) return false;
  g_rejoin_req = false;
  return true;
}

bool scan_requested() {
  std::lock_guard<std::mutex> l(g_req_mu);
  return g_scan_req.has_value();
}

int run_station(IRadio& radio, const std::string& sta_conf,
                std::shared_ptr<Logger> logger) {
  StaConfig cfg;
  std::string error;
  if (!load_sta_config(sta_conf, cfg, error)) {
    logger->warn("radio: wi-fi config: {}", error);
    logger->warn("radio: event: wifi failed");
    return 1;
  }
  if (!g_tap.open(cfg.tap, error)) {
    logger->warn("radio: wi-fi TAP: {}", error);
    logger->warn("radio: event: wifi failed");
    return 1;
  }
  g_tap.set_write_threads(1);
  g_tap.set_connected(true);
  {
    const auto& mac = g_tap.mac();
    std::memcpy(g_own.data(), mac.data(), 6);
  }
  g_ssid = cfg.ssid;
  g_open = cfg.open;
  g_psk = cfg.open ? std::string() : (cfg.passphrase.empty() ? cfg.psk_hex : cfg.passphrase);
  g_have_want_bssid = cfg.have_bssid;
  if (cfg.have_bssid) std::memcpy(g_want_bssid.data(), cfg.bssid_bytes, 6);
  g_armed = false;
  g_prev_state = 0xff;
  g_next_join_ms = 0;
  g_scan_idx = 0;
  g_scan_switch_ms = now_ms();
  g_last_probe_ms = 0;
  g_ptk_gen = 0;
  g_gtk_gen = 0;
  g_tx_pn = 1;
  g_sta_scan_report = false;
  g_sta_scan_active.store(false);
  {
    std::lock_guard<std::mutex> l(g_mu);
    g_bss.set_wanted(g_ssid);
    const bool ok = g_open ? g_sm.configure_open(g_ssid, g_own.data())
                           : g_sm.configure(g_crypto, g_ssid, g_psk.c_str(), g_own.data());
    if (!ok) {
      logger->warn("radio: wi-fi: cannot join this network with WPA2-PSK");
      logger->warn("radio: event: wifi failed");
      g_tap.set_connected(false);
      return 1;
    }
  }
  g_rt = devourer::build_stream_radiotap(devourer::parse_tx_mode_str("6M"));
  g_rt_ack = devourer::build_stream_radiotap(devourer::parse_tx_mode_str("6M"), false);
  g_out.clear();
  g_tuned.store(0);
  g_retune_ms.store(0);
  if (cfg.channel) {
    radio.SetMonitorChannel(SelectedChannel{cfg.channel, 0, CHANNEL_WIDTH_20});
    g_tuned.store(cfg.channel);
    g_retune_ms.store(now_ms());
  }

  std::thread rx([&] {
    try { radio.StartRxLoop([](const Packet& p) { on_rx(p); }); } catch (...) {}
  });
  g_tap_stop.store(false);
  std::thread tap_thread([] { tap_loop(); });

  while (!g_devourer_should_stop) {
    const uint32_t now = now_ms();
    std::string scan_hex;
    if (take_scan_request(scan_hex)) {
      std::lock_guard<std::mutex> l(g_mu);
      if (g_sm.state() == StationSm::State::Connected) {
        logger->warn("radio: event: scan-started");
        const unsigned n = emit_station_bss(*logger);
        logger->warn("radio: event: scan-done {}", n);
      } else {
        g_sta_scan_active.store(true);
        g_sta_scan_until = now + kScanDwellMs * (uint32_t)kScanChannelCount;
        g_sta_scan_report = true;
        g_scan_idx = 0;
        g_scan_switch_ms = now;
        logger->warn("radio: event: scan-started");
      }
    }
    if (take_rejoin_request()) {
      std::lock_guard<std::mutex> l(g_mu);
      if (g_sm.state() == StationSm::State::Connected) g_sm.leave(1);
    }
    uint8_t want = 0;
    std::vector<std::vector<uint8_t>> outgoing;
    {
      std::lock_guard<std::mutex> l(g_mu);
      g_sm.tick(now);
      const StationSm::State st = g_sm.state();
      if ((uint32_t)st != g_prev_state) {
        g_prev_state = (uint32_t)st;
        if (st == StationSm::State::Failed) g_next_join_ms = now + kJoinBackoffMs;
        logger->warn("radio: event: wifi {}", wifi_state_name(st));
      }
      std::vector<uint8_t> f;
      while (g_sm.pop_tx(&f)) enqueue_mpdu(std::move(f));
      want = supervise(now);
      if (g_sta_scan_report && !g_sta_scan_active.load()) {
        g_sta_scan_report = false;
        logger->warn("radio: event: scan-started");
        const unsigned n = emit_station_bss(*logger);
        logger->warn("radio: event: scan-done {}", n);
      }
      outgoing.assign(std::make_move_iterator(g_out.begin()),
                      std::make_move_iterator(g_out.end()));
      g_out.clear();
    }
    // Radio calls stay outside g_mu: they wait for the RX callback, which
    // takes g_mu. Tune FIRST, so frames queued by a join air on the BSS's
    // channel.
    if (want && want != g_tuned.load()) tune(radio, want);
    for (const auto& frame : outgoing)
      radio.send_packet(frame.data(), frame.size());
    // The pending arm: outside g_mu (see the note at the state above), with a
    // bounded retry like the station client's.
    if (g_have_pending_arm && (int32_t)(now - g_next_arm_ms) >= 0) {
      devourer::MacAddr own, ap;
      own.bytes = g_own;
      std::memcpy(ap.bytes.data(), g_pending_arm.data(), 6);
      if (radio.SetStationIdentity(own, ap)) {
        std::memcpy(g_armed_bssid.data(), g_pending_arm.data(), 6);
        g_armed = true;
        std::lock_guard<std::mutex> l(g_mu);
        g_have_pending_arm = false;
        g_join_ready = true;
      } else {
        g_arm_tries++;
        g_next_arm_ms = now + 1000;
        if (g_arm_tries >= 5) {
          std::lock_guard<std::mutex> l(g_mu);
          g_have_pending_arm = false;
          g_next_join_ms = now + kJoinBackoffMs;
        }
      }
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }

  g_tap_stop.store(true);
  tap_thread.join();
  g_tap.set_connected(false);
  radio.StopRxLoop();
  rx.join();
  // The RX thread is gone, so this control call cannot deadlock.
  if (g_armed) radio.ClearStationIdentity();
  radio.Stop();
  return 0;
}

bool scan_rx(const Packet& p) {
  if (!g_awdl_scan_active.load(std::memory_order_acquire)) return false;
  if (p.RxAtrib.crc_err) return true;
  size_t len = p.Data.size();
  if (p.RxAtrib.fcs_present) {
    if (len < 4) return true;
    len -= 4;
  }
  if (len < 24) return true;
  const uint8_t* f = p.Data.data();
  if (f[0] != devourer::sta::kFcBeacon && f[0] != devourer::sta::kFcProbeResp) return true;
  BssInfo info;
  if (!devourer::sta::parse_beacon(f, len, &info)) return true;
  const uint8_t rx_chan = g_awdl_scan_chan.load();
  uint8_t channel = info.channel;
  if (channel == 0) channel = rx_chan;
  if (channel == 0) return true;
  const int8_t dbm = rssi_dbm(p.RxAtrib.rssi[0]);
  const std::string sec = security_of(info);
  std::lock_guard<std::mutex> l(g_awdl_scan_mu);
  for (auto& b : g_awdl_scan_bss) {
    if (std::memcmp(b.bssid.data(), info.bssid, 6) == 0) {
      if (!info.ssid.empty()) b.ssid = info.ssid;
      b.channel = channel;
      b.dbm = dbm;
      b.security = sec;
      b.seen = now_ms();
      return true;
    }
  }
  if (g_awdl_scan_bss.size() >= 96) return true;
  ScanBss b;
  std::memcpy(b.bssid.data(), info.bssid, 6);
  b.ssid = info.ssid;
  b.channel = channel;
  b.dbm = dbm;
  b.security = sec;
  b.seen = now_ms();
  g_awdl_scan_bss.push_back(std::move(b));
  return true;
}

void run_awdl_scan(IRadio& radio, uint8_t restore_channel,
                   uint8_t restore_width_mhz, const std::string& ssid_hex,
                   std::shared_ptr<Logger> logger) {
  std::string probe_ssid;
  for (size_t i = 0; i + 1 < ssid_hex.size() && probe_ssid.size() < 32; i += 2) {
    char b[3] = {ssid_hex[i], ssid_hex[i + 1], 0};
    char* end = nullptr;
    const long v = std::strtol(b, &end, 16);
    if (end != b + 2 || v < 0 || v > 255) { probe_ssid.clear(); break; }
    probe_ssid.push_back((char)v);
  }
  std::array<uint8_t, 6> own{};
  if (!radio.GetPermanentMacAddress(own.data())) {
    own = {0x02, 0x4e, 0x4b, 0x57, 0x49, 0x46};
  }
  const std::vector<uint8_t> rt = devourer::build_stream_radiotap(devourer::parse_tx_mode_str("6M"));
  {
    std::lock_guard<std::mutex> l(g_awdl_scan_mu);
    g_awdl_scan_bss.clear();
  }
  g_awdl_scan_active.store(true, std::memory_order_release);
  logger->warn("radio: event: scan-started");
  devourer::sta::SeqCounter seq;
  for (uint8_t ch : kScanChannels) {
    radio.SetMonitorChannel(SelectedChannel{ch, 0, CHANNEL_WIDTH_20});
    g_awdl_scan_chan.store(ch);
    std::this_thread::sleep_for(std::chrono::milliseconds(25));
    std::vector<uint8_t> m = devourer::sta::build_probe_req(own.data(), probe_ssid, ch, ch > 14);
    if (!m.empty() && !rt.empty()) {
      devourer::sta::assign_seq(m, seq.next());
      std::vector<uint8_t> f;
      f.reserve(rt.size() + m.size());
      f.insert(f.end(), rt.begin(), rt.end());
      f.insert(f.end(), m.begin(), m.end());
      radio.send_packet(f.data(), f.size());
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(85));
  }
  if (restore_channel)
    radio.SetMonitorChannel(SelectedChannel{restore_channel, 0, width_of(restore_width_mhz)});
  g_awdl_scan_chan.store(0);
  std::vector<ScanBss> results;
  {
    std::lock_guard<std::mutex> l(g_awdl_scan_mu);
    results = g_awdl_scan_bss;
    g_awdl_scan_bss.clear();
  }
  unsigned n = 0;
  for (const auto& b : results) {
    if (b.ssid.empty()) continue;
    logger->warn("radio: event: bss {} {} {} {} {}",
                 mac_text(b.bssid.data()), (int)b.channel, (int)b.dbm, b.security,
                 hex_text(b.ssid));
    n++;
  }
  logger->warn("radio: event: scan-done {}", n);
  g_awdl_scan_active.store(false, std::memory_order_release);
}

}  // namespace rtlwifi
