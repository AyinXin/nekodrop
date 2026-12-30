// SPDX-License-Identifier: GPL-2.0-only
// WLAN Direct group owner (AP) on the RTL8812CU through devourer. The
// protocol shape follows devourer's tests/ap_wpa2.cpp (bench-validated against
// a real station): beacon with the RSN IE, probe/auth/assoc answers, the
// WPA2-PSK 4-way handshake (msg1 ANonce -> msg2 MIC -> msg3 wrapped GTK ->
// msg4), software CCMP in both directions, and DHCP/ARP/ICMP answered in this
// process. Unlike that harness, everything the phone sends to another host is
// bridged to a TAP adapter so Windows owns TCP; the daemon answers ARP for the
// AP IP and the lease IP, and DHCP for the joining station.
//
// Crypto primitives (PBKDF2, PRF, EAPOL-Key frames, MIC check) come from
// devourer's src/sta headers; WinCrypto supplies AES-CCM, HMAC-SHA1, PBKDF2
// and the AES key wrap added for msg3. Single station only (the harness and
// docs/ap-mode.md scope); GTK rekey and power-save buffering are out of scope.
#include "ap_engine.h"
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
// devourer's sta headers trip /W4 /WX on MSVC (constant-mask casts, unused
// parameters); suppress for the includes only, this file stays warned.
#pragma warning(push)
#pragma warning(disable : 4100 4310 4244 4245 4267 4365 4018 4389 4127)
#include "sta/BssTable.h"
#include "sta/Ccmp.h"
#include "sta/Dot11.h"
#include "sta/Eapol.h"
#pragma warning(pop)

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <iterator>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace rtlwifi {
namespace {

using devourer::sta::EapolKey;
using devourer::sta::MicCheck;

constexpr uint8_t kBroadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

std::mutex g_mu;
WinCrypto g_crypto;
std::shared_ptr<Logger> g_log;

std::string g_ssid;
uint8_t g_pmk[32] = {};
std::array<uint8_t, 6> g_bssid{};
uint8_t g_chan = 6;
uint8_t g_ip[4] = {192, 168, 99, 1};
uint8_t g_lease[4] = {192, 168, 99, 2};
uint8_t g_beacon_tu = 25;

std::vector<uint8_t> g_rt, g_rt_ack;
std::deque<std::vector<uint8_t>> g_out;
devourer::sta::SeqCounter g_seq;

// One station at a time: the association that keyed the link owns the data
// plane until it leaves or reassociates.
std::array<uint8_t, 6> g_sta{};
bool g_sta_valid = false;
int g_state = 0;  // 0 idle, 1 msg1 sent, 2 keys installed
uint8_t g_anonce[32] = {};
uint8_t g_snonce[32] = {};
uint8_t g_ptk[48] = {};
uint8_t g_gtk[16] = {};
uint64_t g_replay = 0;
uint64_t g_tx_pn = 1;
devourer::sta::CcmpReplay g_rx_replay;
devourer::sta::DupDetector g_dup;

TapAdapter g_tap;
bool g_tap_open = false;
std::atomic<bool> g_tap_stop{false};

// ---- Wi-Fi page scans while the group owner runs ----------------------------
// The service's "scan[ <ssid hex>]" reaches the stdin thread in wifi_engine.cpp;
// the main loop below consumes it. A beaconing chip cannot listen on another
// channel, so the sweep stops the beacon first and starts it again afterwards;
// results go out as the same "event: bss" / "scan-done" lines the station and
// AWDL modes emit, which the service already parses.
constexpr uint8_t kScanChannels[] = {
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    36, 40, 44, 48, 52, 56, 60, 64,
    100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
    149, 153, 157, 161, 165};
struct ScanBss {
  std::array<uint8_t, 6> bssid{};
  std::string ssid;
  uint8_t channel = 0;
  int8_t dbm = -128;
  std::string security;
};
std::mutex g_scan_mu;
std::atomic<bool> g_scanning{false};
std::atomic<uint8_t> g_scan_chan{0};
std::vector<ScanBss> g_scan_bss;
std::vector<uint8_t> g_beacon_frame;

std::string mac_text(const uint8_t m[6]) {
  char b[20];
  std::snprintf(b, sizeof b, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2],
                m[3], m[4], m[5]);
  return b;
}

std::string hex_text(const std::string& s) {
  static const char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(s.size() * 2);
  for (unsigned char c : s) {
    out.push_back(kHex[c >> 4]);
    out.push_back(kHex[c & 15]);
  }
  return out;
}

int8_t rssi_dbm(uint8_t raw) {
  if (raw == 0) return -128;
  const int dbm = (int)raw - 110;
  return (int8_t)(dbm < -128 ? -128 : (dbm > 127 ? 127 : dbm));
}

// Same mapping the station engine reports, so the Wi-Fi page labels networks
// identically whichever radio mode scanned them.
std::string security_of(const devourer::sta::BssInfo& b) {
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

// RX side of a running scan: beacons and probe responses go into the scan
// table instead of the association handlers.
void scan_rx_frame(const uint8_t* f, size_t len, int8_t dbm) {
  if (f[0] != devourer::sta::kFcBeacon && f[0] != devourer::sta::kFcProbeResp)
    return;
  devourer::sta::BssInfo info;
  if (!devourer::sta::parse_beacon(f, len, &info)) return;
  const uint8_t rx_chan = g_scan_chan.load(std::memory_order_relaxed);
  uint8_t channel = info.channel;
  if (channel == 0) channel = rx_chan;
  if (channel == 0) return;
  const std::string sec = security_of(info);
  std::lock_guard<std::mutex> l(g_scan_mu);
  for (auto& b : g_scan_bss) {
    if (std::memcmp(b.bssid.data(), info.bssid, 6) == 0) {
      if (!info.ssid.empty()) b.ssid = info.ssid;
      b.channel = channel;
      b.dbm = dbm;
      b.security = sec;
      return;
    }
  }
  if (g_scan_bss.size() >= 96) return;
  ScanBss b;
  std::memcpy(b.bssid.data(), info.bssid, 6);
  b.ssid = info.ssid;
  b.channel = channel;
  b.dbm = dbm;
  b.security = sec;
  g_scan_bss.push_back(std::move(b));
}

uint16_t csum16(const uint8_t* d, size_t len) {
  uint32_t s = 0;
  for (size_t i = 0; i + 1 < len; i += 2)
    s += (uint32_t)(((uint32_t)d[i] << 8) | d[i + 1]);
  if (len & 1) s += (uint32_t)((uint32_t)d[len - 1] << 8);
  while (s >> 16) s = (s & 0xffffu) + (s >> 16);
  return (uint16_t)~s;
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

// The SSID, rate set, DS parameter and WPA2-PSK RSN element every beacon,
// probe response and association response here advertises.
void append_ap_ies(std::vector<uint8_t>& m, bool include_ssid) {
  if (include_ssid) devourer::sta::append_ssid(m, g_ssid);
  if (g_chan <= 14)
    devourer::sta::append_supported_rates(m);
  else
    devourer::sta::append_supported_rates_5g(m);
  devourer::sta::append_ds_params(m, g_chan);
  devourer::sta::append_rsn_ccmp_psk(m);
}

std::vector<uint8_t> build_beacon() {
  std::vector<uint8_t> m = devourer::sta::mgmt_hdr(
      devourer::sta::kFcBeacon, kBroadcast, g_bssid.data(), g_bssid.data());
  m.insert(m.end(), 8, 0);  // timestamp
  devourer::sta::put_le16(m, 100);     // beacon interval field
  devourer::sta::put_le16(m, 0x0011);  // ESS + Privacy
  append_ap_ies(m, true);
  devourer::sta::append_tim(m);
  std::vector<uint8_t> bcn;
  bcn.reserve(g_rt.size() + m.size());
  bcn.insert(bcn.end(), g_rt.begin(), g_rt.end());
  bcn.insert(bcn.end(), m.begin(), m.end());
  return bcn;
}

// ---- TX helpers (all called with g_mu held) --------------------------------

void send_probe_resp_locked(const uint8_t* sta) {
  std::vector<uint8_t> m = devourer::sta::mgmt_hdr(
      devourer::sta::kFcProbeResp, sta, g_bssid.data(), g_bssid.data());
  m.insert(m.end(), 8, 0);
  devourer::sta::put_le16(m, 100);
  devourer::sta::put_le16(m, 0x0011);
  append_ap_ies(m, true);
  devourer::sta::assign_seq(m, g_seq.next());
  enqueue_mpdu(std::move(m));
}

void send_auth_resp_locked(const uint8_t* sta) {
  std::vector<uint8_t> m = devourer::sta::mgmt_hdr(
      devourer::sta::kFcAuth, sta, g_bssid.data(), g_bssid.data());
  m.insert(m.end(), {0x00, 0x00, 0x02, 0x00, 0x00, 0x00});
  devourer::sta::assign_seq(m, g_seq.next());
  enqueue_mpdu(std::move(m));
}

void send_assoc_resp_locked(const uint8_t* sta) {
  std::vector<uint8_t> m = devourer::sta::mgmt_hdr(
      devourer::sta::kFcAssocResp, sta, g_bssid.data(), g_bssid.data());
  m.insert(m.end(), {0x11, 0x00, 0x00, 0x00, 0x01, 0xc0});
  append_ap_ies(m, false);
  devourer::sta::assign_seq(m, g_seq.next());
  enqueue_mpdu(std::move(m));
}

// EAPOL-Key frames air as unprotected from-DS data frames (802.11i): the
// 4-way handshake itself is MIC-protected, never CCMP-protected.
void send_eapol_locked(std::vector<uint8_t>&& eapol) {
  if (eapol.empty()) return;
  std::vector<uint8_t> m = devourer::sta::data_hdr_from_ds(
      g_sta.data(), g_bssid.data(), g_bssid.data(), false, g_seq.next());
  devourer::sta::append_llc_snap(m, 0x888e);
  m.insert(m.end(), eapol.begin(), eapol.end());
  enqueue_mpdu(std::move(m));
}

void send_msg1_locked() {
  if (!random_bytes(g_anonce, sizeof g_anonce)) return;
  g_replay++;
  const uint16_t ki = (uint16_t)(0x0002u | devourer::sta::kKiPairwise |
                                 devourer::sta::kKiAck);
  std::vector<uint8_t> e = devourer::sta::build_eapol_key(
      ki, 16, g_replay, g_anonce, nullptr, nullptr, 0, nullptr, nullptr, 2);
  send_eapol_locked(std::move(e));
  g_state = 1;
  g_log->info("radio: ap: msg1 (ANonce) -> {}", mac_text(g_sta.data()));
}

void send_msg3_locked() {
  if (!random_bytes(g_gtk, sizeof g_gtk)) return;
  std::vector<uint8_t> kd;
  devourer::sta::append_rsn_ccmp_psk(kd);
  static const uint8_t kGtkKde[8] = {0xdd, 0x16, 0x00, 0x0f,
                                     0xac, 0x01, 0x01, 0x00};
  kd.insert(kd.end(), kGtkKde, kGtkKde + sizeof kGtkKde);
  kd.insert(kd.end(), g_gtk, g_gtk + sizeof g_gtk);
  if (kd.size() % 8) {  // 802.11i pad: one 0xDD then zeros
    kd.push_back(0xdd);
    while (kd.size() % 8) kd.push_back(0x00);
  }
  std::vector<uint8_t> wrapped(kd.size() + 8);
  if (!aes_key_wrap(g_ptk + 16, kd.data(), kd.size(), wrapped.data(),
                    wrapped.size())) {
    g_log->warn("radio: ap: msg3 GTK wrap failed");
    return;
  }
  g_replay++;
  const uint16_t ki =
      (uint16_t)(0x0002u | devourer::sta::kKiPairwise | devourer::sta::kKiInstall |
                 devourer::sta::kKiAck | devourer::sta::kKiMic |
                 devourer::sta::kKiSecure | devourer::sta::kKiEncrypted);
  std::vector<uint8_t> e = devourer::sta::build_eapol_key(
      ki, 16, g_replay, g_anonce, nullptr, wrapped.data(), wrapped.size(),
      &g_crypto, g_ptk, 2);
  if (e.empty()) {
    g_log->warn("radio: ap: msg3 build failed");
    return;
  }
  send_eapol_locked(std::move(e));
  g_log->info("radio: ap: msg3 (GTK, MIC) -> {}", mac_text(g_sta.data()));
}

// Protect one from-DS MSDU (LLC/SNAP already built) to the station with the
// pairwise TK and air it.
bool ccmp_tx_locked(uint16_t ethertype, const uint8_t* payload, size_t len) {
  if (g_state != 2 || !g_sta_valid) return false;
  std::vector<uint8_t> hdr = devourer::sta::data_hdr_from_ds(
      g_sta.data(), g_bssid.data(), g_bssid.data(), true, g_seq.next());
  std::vector<uint8_t> plain;
  devourer::sta::append_llc_snap(plain, ethertype);
  plain.insert(plain.end(), payload, payload + len);
  const size_t cap = devourer::sta::ccmp_encrypted_len(hdr.size(), plain.size());
  if (cap == 0) return false;
  std::vector<uint8_t> f(cap);
  const size_t n = devourer::sta::ccmp_encrypt(
      g_crypto, g_ptk + 32, hdr.data(), hdr.size(), g_bssid.data(), g_tx_pn, 0,
      plain.data(), plain.size(), f.data(), f.size());
  if (n == 0) return false;
  g_tx_pn++;
  f.resize(n);
  return enqueue_mpdu(std::move(f));
}

// ---- in-daemon responders (g_mu held) --------------------------------------

void reply_arp_locked(const uint8_t* req, size_t len) {
  if (len < 28 || g_state != 2) return;
  if ((uint16_t)(((uint16_t)req[6] << 8) | req[7]) != 1) return;  // request
  if (std::memcmp(req + 24, g_ip, 4) != 0) return;               // who has AP IP
  uint8_t a[28] = {0,    1,    8,    0,    6,    4,    0,    2,    0, 0,
                   0,    0,    0,    0,    0,    0,    0,    0,    0, 0,
                   0,    0,    0,    0,    0,    0,    0,    0};
  std::memcpy(a + 8, g_bssid.data(), 6);
  std::memcpy(a + 14, g_ip, 4);
  std::memcpy(a + 18, req + 8, 6);   // target = requester's hardware address
  std::memcpy(a + 24, req + 14, 4);  // target protocol address
  ccmp_tx_locked(0x0806, a, sizeof a);
}

void reply_icmp_locked(const uint8_t* ip, size_t len) {
  if (len < 28 || g_state != 2) return;
  const size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
  if (ihl < 20 || len < ihl + 8) return;
  if (ip[9] != 1) return;
  if (ip[ihl] != 8) return;  // echo request
  std::vector<uint8_t> r(ip, ip + len);
  std::memcpy(r.data() + 12, g_ip, 4);
  std::memcpy(r.data() + 16, ip + 12, 4);
  r[10] = r[11] = 0;
  const uint16_t ic = csum16(r.data(), ihl);
  r[10] = (uint8_t)(ic >> 8);
  r[11] = (uint8_t)(ic & 0xff);
  r[ihl] = 0;
  r[ihl + 2] = r[ihl + 3] = 0;
  const uint16_t cc = csum16(r.data() + ihl, len - ihl);
  r[ihl + 2] = (uint8_t)(cc >> 8);
  r[ihl + 3] = (uint8_t)(cc & 0xff);
  ccmp_tx_locked(0x0800, r.data(), r.size());
}

// DHCP OFFER (mt 2) / ACK (mt 5) leasing g_lease to the station.
std::vector<uint8_t> dhcp_payload(const uint8_t* sta, const uint8_t* xid,
                                  uint8_t mt) {
  std::vector<uint8_t> b(236, 0);
  b[0] = 2;
  b[1] = 1;
  b[2] = 6;
  std::memcpy(&b[4], xid, 4);
  std::memcpy(&b[16], g_lease, 4);
  std::memcpy(&b[20], g_ip, 4);
  std::memcpy(&b[28], sta, 6);
  const uint8_t opt[] = {0x63, 0x82, 0x53, 0x63,
                         53,   1,    mt,
                         54,   4,    g_ip[0], g_ip[1], g_ip[2], g_ip[3],
                         51,   4,    0, 1, 0x51, 0x80,
                         1,    4,    255, 255, 255, 0,
                         3,    4,    g_ip[0], g_ip[1], g_ip[2], g_ip[3],
                         6,    4,    g_ip[0], g_ip[1], g_ip[2], g_ip[3],
                         255};
  b.insert(b.end(), opt, opt + sizeof opt);
  const size_t ul = 8 + b.size();
  const size_t tot = 20 + ul;
  std::vector<uint8_t> pl(28, 0);
  pl[0] = 0x45;
  pl[2] = (uint8_t)(tot >> 8);
  pl[3] = (uint8_t)(tot & 0xff);
  pl[8] = 64;
  pl[9] = 17;
  std::memcpy(&pl[12], g_ip, 4);
  pl[16] = pl[17] = pl[18] = pl[19] = 0xff;
  const uint16_t ic = csum16(pl.data(), 20);
  pl[10] = (uint8_t)(ic >> 8);
  pl[11] = (uint8_t)(ic & 0xff);
  pl[20] = 0;
  pl[21] = 67;
  pl[22] = 0;
  pl[23] = 68;
  pl[24] = (uint8_t)(ul >> 8);
  pl[25] = (uint8_t)(ul & 0xff);
  pl.insert(pl.end(), b.begin(), b.end());
  return pl;
}

void reply_dhcp_locked(const uint8_t* ip, size_t len) {
  const size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
  if (ihl < 20 || len < ihl + 8 + 240) return;
  const uint8_t* udp = ip + ihl;
  if ((uint16_t)(((uint16_t)udp[2] << 8) | udp[3]) != 67) return;
  const uint8_t* dh = udp + 8;
  const uint8_t* end = ip + len;
  uint8_t m = 0;
  for (const uint8_t* o = dh + 240; o + 1 < end && *o != 0xff;) {
    if (*o == 0) {
      o++;
      continue;
    }
    if (*o == 53 && o + 2 < end) m = o[2];
    o += 2 + o[1];
  }
  const uint8_t reply = (m == 1) ? 2 : (m == 3) ? 5 : 0;
  if (!reply) return;
  const std::vector<uint8_t> dp = dhcp_payload(g_sta.data(), dh + 4, reply);
  ccmp_tx_locked(0x0800, dp.data(), dp.size());
}

// A decrypted MSDU from the station: LLC/SNAP + payload. The daemon answers
// DHCP, ARP for its own IP and ICMP echo; every other IPv4/IPv6 frame is
// written to the TAP adapter so Windows can run TCP with the phone.
void handle_plain_locked(const uint8_t* d, size_t len) {
  if (len < 8 || d[0] != 0xaa || d[1] != 0xaa || d[2] != 0x03) return;
  const uint16_t eth = (uint16_t)(((uint16_t)d[6] << 8) | d[7]);
  const uint8_t* pl = d + 8;
  const size_t pllen = len - 8;
  if (eth == 0x0806 && pllen >= 28) {
    if (std::memcmp(pl + 24, g_ip, 4) == 0) {
      reply_arp_locked(pl, pllen);
      return;
    }
  } else if (eth == 0x0800 && pllen >= 20) {
    if (std::memcmp(pl + 16, g_ip, 4) == 0) {
      if (pl[9] == 1) {
        reply_icmp_locked(pl, pllen);
        return;
      }
      if (pl[9] == 17) {
        reply_dhcp_locked(pl, pllen);
        return;
      }
    }
  }
  if (!g_tap_open) return;
  uint8_t out[2048];
  // The Windows stack only sees frames addressed to its own TAP adapter.
  const size_t n = devourer::sta::msdu_to_eth(g_tap.mac().data(), g_sta.data(),
                                              d, len, out, sizeof out);
  if (n) g_tap.write(out, n);
}

// ---- handshake / RX (g_mu held) --------------------------------------------

void handle_eapol_locked(const uint8_t* e, size_t elen) {
  EapolKey k;
  if (!devourer::sta::parse_eapol_key(e, elen, &k)) return;
  if (!k.pairwise() || !k.has_mic()) return;
  if (g_state == 1 && !k.secure() && !k.install()) {
    // msg2: SNonce + MIC. Re-deriving and re-sending msg3 also covers a
    // retransmitted msg2 (msg3 lost on the air).
    std::memcpy(g_snonce, k.nonce, 32);
    if (!devourer::sta::derive_ptk(g_crypto, g_pmk, g_bssid.data(),
                                   g_sta.data(), g_anonce, g_snonce, g_ptk)) {
      g_log->warn("radio: ap: PTK derivation failed");
      return;
    }
    const MicCheck mc = devourer::sta::eapol_mic_ok(g_crypto, g_ptk, k);
    if (mc != MicCheck::Ok) {
      g_log->warn("radio: ap: msg2 MIC {}",
                  mc == MicCheck::CryptoError ? "crypto error" : "mismatch");
      return;
    }
    g_log->info("radio: ap: msg2 ok (PTK derived)");
    send_msg3_locked();
  } else if (g_state == 1 && k.secure()) {
    // msg4: MIC + Secure -> keys installed, encrypted data may flow.
    if (devourer::sta::eapol_mic_ok(g_crypto, g_ptk, k) != MicCheck::Ok) {
      g_log->warn("radio: ap: msg4 MIC mismatch");
      return;
    }
    g_state = 2;
    g_tx_pn = 1;
    g_rx_replay.reset();
    g_dup.reset();
    g_log->warn("radio: event: ap-station {} connected", mac_text(g_sta.data()));
  } else if (g_state == 2 && k.secure()) {
    // msg4 retransmit (our last EAPOL was lost): nothing left to install.
    g_log->info("radio: ap: msg4 retransmit from {}", mac_text(g_sta.data()));
  }
}

void on_assoc_locked(const uint8_t* sta) {
  std::memcpy(g_sta.data(), sta, 6);
  g_sta_valid = true;
  g_state = 0;
  g_replay = 0;
  std::memset(g_ptk, 0, sizeof g_ptk);
  std::memset(g_gtk, 0, sizeof g_gtk);
  g_tx_pn = 1;
  g_rx_replay.reset();
  g_dup.reset();
  send_assoc_resp_locked(sta);
  g_log->info("radio: ap: station {} associated", mac_text(sta));
  send_msg1_locked();
}

void rx_frame(const uint8_t* mpdu, size_t len) {
  std::lock_guard<std::mutex> l(g_mu);
  if (len < 24) return;
  const uint8_t fc0 = mpdu[0], fc1 = mpdu[1];
  const uint8_t* a1 = mpdu + 4;
  const uint8_t* a2 = mpdu + 10;
  const bool to_us = std::memcmp(a1, g_bssid.data(), 6) == 0;
  const bool group = (a1[0] & 0x01) != 0;

  if (fc0 == devourer::sta::kFcProbeReq && (to_us || group)) {
    send_probe_resp_locked(a2);
    return;
  }
  if (fc0 == devourer::sta::kFcAuth && to_us) {
    send_auth_resp_locked(a2);
    return;
  }
  if ((fc0 == devourer::sta::kFcAssocReq || fc0 == devourer::sta::kFcReassocReq) &&
      to_us) {
    on_assoc_locked(a2);
    return;
  }
  if ((fc0 == devourer::sta::kFcDeauth || fc0 == devourer::sta::kFcDisassoc) &&
      g_sta_valid && std::memcmp(a2, g_sta.data(), 6) == 0) {
    g_state = 0;
    g_log->warn("radio: event: ap-station {} left", mac_text(g_sta.data()));
    return;
  }
  if (fc0 != devourer::sta::kFcData && !devourer::sta::is_qos_data(fc0)) return;
  if (!(fc1 & devourer::sta::kFcToDs) || (fc1 & devourer::sta::kFcFromDs)) return;
  if (g_state == 0 || !g_sta_valid) return;
  if (std::memcmp(a2, g_sta.data(), 6) != 0) return;
  const size_t hlen = devourer::sta::data_hdr_len(fc0, fc1);
  if (len < hlen) return;

  if (!(fc1 & devourer::sta::kFcProtected)) {
    // Only EAPOL-Key is legitimate in the clear.
    if (len < hlen + 8) return;
    const uint8_t* llc = mpdu + hlen;
    if (!(llc[0] == 0xaa && llc[1] == 0xaa && llc[2] == 0x03 && llc[6] == 0x88 &&
          llc[7] == 0x8e))
      return;
    handle_eapol_locked(llc + 8, len - hlen - 8);
    return;
  }
  if (g_state != 2) return;
  const int tid = devourer::sta::is_qos_data(fc0)
                      ? (int)(mpdu[24] & 0x0f)
                      : devourer::sta::CcmpReplay::kNonQosTid;
  const uint16_t seq_ctl = (uint16_t)(mpdu[22] | ((uint16_t)mpdu[23] << 8));
  if (g_dup.is_duplicate((fc1 & devourer::sta::kFcRetry) != 0, seq_ctl, tid))
    return;
  const size_t cap = devourer::sta::ccmp_decrypted_len(len, hlen);
  if (cap == 0) return;
  std::vector<uint8_t> plain(cap);
  size_t plen = 0;
  uint64_t pn = 0;
  if (!devourer::sta::ccmp_decrypt(g_crypto, g_ptk + 32, mpdu, len, hlen, a2,
                                   plain.data(), plain.size(), &plen, &pn))
    return;
  if (!g_rx_replay.accept(pn, tid)) return;
  if (plen >= 8 && plain[0] == 0xaa && plain[1] == 0xaa && plain[2] == 0x03 &&
      plain[6] == 0x88 && plain[7] == 0x8e) {
    handle_eapol_locked(plain.data() + 8, plen - 8);
    return;
  }
  handle_plain_locked(plain.data(), plen);
}

void on_rx(const Packet& p) {
  size_t len = p.Data.size();
  if (p.RxAtrib.fcs_present) len = len >= 4 ? len - 4 : 0;
  if (p.RxAtrib.crc_err || len < 24) return;
  try {
    if (g_scanning.load(std::memory_order_relaxed)) {
      scan_rx_frame(p.Data.data(), len, rssi_dbm(p.RxAtrib.rssi[0]));
      return;
    }
    rx_frame(p.Data.data(), len);
  } catch (...) {
  }
}

// ---- downstream: Windows stack -> phone (g_mu held) ------------------------

void tap_down_locked(const uint8_t* eth, size_t len) {
  if (len < 14) return;
  const uint16_t et = (uint16_t)(((uint16_t)eth[12] << 8) | eth[13]);
  if (et == 0x0806 && len >= 14 + 28) {
    // Windows ARPing for the lease: answer as the phone's MAC so its stack
    // sends the phone's IP traffic to the station address the AP encrypts to.
    const uint8_t* arp = eth + 14;
    if ((uint16_t)(((uint16_t)arp[6] << 8) | arp[7]) == 1 && g_sta_valid &&
        std::memcmp(arp + 24, g_lease, 4) == 0) {
      uint8_t rep[14 + 28];
      std::memcpy(rep, arp + 8, 6);           // DA = requester's MAC
      std::memcpy(rep + 6, g_sta.data(), 6);  // SA = phone MAC
      rep[12] = 0x08;
      rep[13] = 0x06;
      uint8_t* a = rep + 14;
      a[0] = 0;
      a[1] = 1;
      a[2] = 8;
      a[3] = 0;
      a[4] = 6;
      a[5] = 4;
      a[6] = 0;
      a[7] = 2;
      std::memcpy(a + 8, g_sta.data(), 6);
      std::memcpy(a + 14, g_lease, 4);
      std::memcpy(a + 18, arp + 8, 6);
      std::memcpy(a + 24, arp + 14, 4);
      g_tap.write(rep, sizeof rep);
    }
    return;
  }
  if (g_state != 2 || !g_sta_valid) return;
  if (std::memcmp(eth, g_sta.data(), 6) != 0) return;
  if (et != 0x0800 && et != 0x86dd) return;
  ccmp_tx_locked(et, eth + 14, len - 14);
}

void tap_loop() {
  std::vector<uint8_t> frame;
  while (!g_tap_stop.load(std::memory_order_relaxed)) {
    frame.clear();
    g_tap.read(frame, 200);
    if (frame.empty()) continue;
    try {
      std::lock_guard<std::mutex> l(g_mu);
      if (!frame.empty()) tap_down_locked(frame.data(), frame.size());
    } catch (...) {
    }
  }
}

bool parse_ipv4(const std::string& s, uint8_t out[4]) {
  unsigned a = 0, b = 0, c = 0, d = 0;
  char tail = 0;
  if (std::sscanf(s.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) != 4)
    return false;
  if (a > 255 || b > 255 || c > 255 || d > 255) return false;
  out[0] = (uint8_t)a;
  out[1] = (uint8_t)b;
  out[2] = (uint8_t)c;
  out[3] = (uint8_t)d;
  return true;
}

}  // namespace

bool load_ap_config(const std::string& path, ApConfig& out, std::string& error) {
  FILE* f = std::fopen(path.c_str(), "rb");
  if (!f) {
    error = "cannot open ap.conf";
    return false;
  }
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
    else if (k == "ip") {
      if (!parse_ipv4(v, out.ip)) {
        std::fclose(f);
        error = "ap.conf ip is malformed";
        return false;
      }
    } else if (k == "lease") {
      if (!parse_ipv4(v, out.lease_ip)) {
        std::fclose(f);
        error = "ap.conf lease is malformed";
        return false;
      }
    } else if (k == "beacon_tu") {
      out.beacon_tu = (uint8_t)std::atoi(v.c_str());
    }
  }
  std::fclose(f);
  if (out.ssid.empty() || out.ssid.size() > 32) {
    error = "ap.conf ssid is missing or longer than 32 bytes";
    return false;
  }
  if (out.passphrase.empty() && out.psk_hex.empty()) {
    error = "ap.conf has no passphrase";
    return false;
  }
  if (out.channel == 0 || out.channel > 165) {
    error = "ap.conf channel is out of range";
    return false;
  }
  if (!out.bssid.empty()) {
    unsigned m[6];
    char tail = 0;
    if (std::sscanf(out.bssid.c_str(), "%x:%x:%x:%x:%x:%x%c", &m[0], &m[1],
                    &m[2], &m[3], &m[4], &m[5], &tail) != 6 ||
        m[0] > 255 || m[1] > 255 || m[2] > 255 || m[3] > 255 || m[4] > 255 ||
        m[5] > 255) {
      error = "ap.conf bssid is malformed";
      return false;
    }
    out.have_bssid = true;
    for (int i = 0; i < 6; i++) out.bssid_bytes[i] = (uint8_t)m[i];
  }
  return true;
}

int run_ap(IRadio& radio, const std::string& ap_conf,
           std::shared_ptr<Logger> logger) {
  ApConfig cfg;
  std::string error;
  if (!load_ap_config(ap_conf, cfg, error)) {
    logger->warn("radio: ap config: {}", error);
    return 1;
  }
  g_log = logger;
  g_ssid = cfg.ssid;
  g_chan = cfg.channel;
  std::memcpy(g_ip, cfg.ip, 4);
  std::memcpy(g_lease, cfg.lease_ip, 4);
  g_beacon_tu = cfg.beacon_tu ? cfg.beacon_tu : 25;

  // BSSID must be a unicast address (a station cannot authenticate to a
  // group address); the card's own MAC is the natural choice, made local.
  std::array<uint8_t, 6> mac{};
  if (cfg.have_bssid) {
    mac = cfg.bssid_bytes;
  } else if (!radio.GetPermanentMacAddress(mac.data())) {
    mac = {0x02, 0x4e, 0x4b, 0x44, 0x52, 0x54};
  }
  mac[0] = (uint8_t)((mac[0] | 0x02) & 0xfe);
  g_bssid = mac;

  const std::string pass =
      cfg.passphrase.empty() ? cfg.psk_hex : cfg.passphrase;
  if (!devourer::sta::pmk_from_psk(g_crypto, pass.c_str(), g_ssid, g_pmk)) {
    logger->warn("radio: ap: cannot use this WPA2-PSK");
    return 1;
  }

  if (!cfg.tap.empty()) {
    std::string terr;
    if (g_tap.open(cfg.tap, terr)) {
      g_tap.set_write_threads(1);
      g_tap.set_connected(true);
      g_tap_open = true;
    } else {
      logger->warn("radio: ap: TAP not open ({}); traffic stays in the daemon",
                   terr);
      g_tap_open = false;
    }
  }

  g_rt = devourer::build_stream_radiotap(devourer::parse_tx_mode_str("6M"));
  g_rt_ack = devourer::build_stream_radiotap(devourer::parse_tx_mode_str("6M"), false);
  radio.SetMonitorChannel(SelectedChannel{g_chan, 0, CHANNEL_WIDTH_20});
  const std::vector<uint8_t> beacon = build_beacon();
  g_beacon_frame = beacon;
  if (!radio.StartBeacon(beacon.data(), beacon.size(), (int)g_beacon_tu)) {
    logger->warn("radio: ap: beacon start failed");
    if (g_tap_open) {
      g_tap.set_connected(false);
      g_tap_open = false;
    }
    return 1;
  }

  std::thread rx([&] {
    try {
      radio.StartRxLoop([](const Packet& p) { on_rx(p); });
    } catch (...) {
    }
  });
  std::thread tap_thread;
  g_tap_stop.store(false, std::memory_order_relaxed);
  if (g_tap_open) tap_thread = std::thread([] { tap_loop(); });

  logger->warn("radio: event: ap-started {} {} {}", hex_text(g_ssid),
               (int)g_chan, mac_text(g_bssid.data()));

  while (!g_devourer_should_stop) {
    // The Wi-Fi page asked for a scan while the group owner is up: stop the
    // beacon, sweep the channels like run_awdl_scan does, then resume the AP
    // on its own channel. Stations see the beacon pause as a short gap.
    std::string scan_hex;
    if (take_scan_request(scan_hex)) {
      std::string probe_ssid;
      for (size_t i = 0; i + 1 < scan_hex.size() && probe_ssid.size() < 32; i += 2) {
        char b[3] = {scan_hex[i], scan_hex[i + 1], 0};
        char* end = nullptr;
        const long v = std::strtol(b, &end, 16);
        if (end != b + 2 || v < 0 || v > 255) {
          probe_ssid.clear();
          break;
        }
        probe_ssid.push_back((char)v);
      }
      {
        std::lock_guard<std::mutex> l(g_scan_mu);
        g_scan_bss.clear();
      }
      logger->warn("radio: event: scan-started");
      for (int i = 0; i < 3; i++) {
        if (radio.StopBeacon()) break;
      }
      g_scanning.store(true, std::memory_order_release);
      devourer::sta::SeqCounter seq;
      for (uint8_t ch : kScanChannels) {
        radio.SetMonitorChannel(SelectedChannel{ch, 0, CHANNEL_WIDTH_20});
        g_scan_chan.store(ch);
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
        std::vector<uint8_t> m =
            devourer::sta::build_probe_req(g_bssid.data(), probe_ssid, ch, ch > 14);
        if (!m.empty() && !g_rt.empty()) {
          devourer::sta::assign_seq(m, seq.next());
          std::vector<uint8_t> f;
          f.reserve(g_rt.size() + m.size());
          f.insert(f.end(), g_rt.begin(), g_rt.end());
          f.insert(f.end(), m.begin(), m.end());
          radio.send_packet(f.data(), f.size());
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(85));
      }
      g_scan_chan.store(0);
      radio.SetMonitorChannel(SelectedChannel{g_chan, 0, CHANNEL_WIDTH_20});
      g_scanning.store(false, std::memory_order_release);
      bool restarted = false;
      for (int i = 0; i < 3 && !restarted; i++)
        restarted =
            radio.StartBeacon(g_beacon_frame.data(), g_beacon_frame.size(), (int)g_beacon_tu);
      if (!restarted) logger->warn("radio: ap: beacon restart after scan failed");
      std::vector<ScanBss> results;
      {
        std::lock_guard<std::mutex> l(g_scan_mu);
        results.swap(g_scan_bss);
      }
      unsigned n = 0;
      for (const auto& b : results) {
        if (b.ssid.empty()) continue;
        logger->warn("radio: event: bss {} {} {} {} {}", mac_text(b.bssid.data()),
                     (int)b.channel, (int)b.dbm, b.security, hex_text(b.ssid));
        n++;
      }
      logger->warn("radio: event: scan-done {}", n);
    }
    std::vector<std::vector<uint8_t>> outgoing;
    {
      std::lock_guard<std::mutex> l(g_mu);
      outgoing.assign(std::make_move_iterator(g_out.begin()),
                      std::make_move_iterator(g_out.end()));
      g_out.clear();
    }
    // Radio TX stays outside g_mu: an IRadio call waits for the RX callback,
    // which takes g_mu.
    for (const auto& frame : outgoing)
      radio.send_packet(frame.data(), frame.size());
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }

  if (g_tap_open) {
    g_tap_stop.store(true, std::memory_order_relaxed);
    tap_thread.join();
    g_tap.set_connected(false);
  }
  radio.StopRxLoop();
  rx.join();
  // The chip beacons autonomously until stopped; a failed stop is retried
  // (IRadio.h) before the port is reused or the process exits.
  bool silenced = false;
  for (int i = 0; i < 3 && !silenced; i++) silenced = radio.StopBeacon();
  if (!silenced)
    logger->warn("radio: ap: beacon still on the air after 3 stop attempts");
  radio.Stop();
  return 0;
}

}  // namespace rtlwifi
