// SPDX-License-Identifier: GPL-2.0-only
// BCrypt (CNG) implementations of devourer::sta::CryptoOps: the station core
// asks for AES-128-CCM, HMAC-SHA1, PBKDF2-HMAC-SHA1 and RFC 3394 unwrap.
#pragma once
#include <cstddef>
#include <cstdint>
#include "sta/CryptoOps.h"

namespace rtlwifi {

class WinCrypto final : public devourer::sta::CryptoOps {
 public:
  bool aes_ccm(bool encrypt, const uint8_t key[16], const uint8_t nonce[13],
               const uint8_t* aad, size_t aad_len, const uint8_t* in,
               size_t in_len, uint8_t* out, uint8_t* tag) override;
  bool hmac_sha1(const uint8_t* key, size_t key_len, const uint8_t* data,
                 size_t data_len, uint8_t out[20]) override;
  bool pbkdf2_sha1(const char* passphrase, const uint8_t* salt,
                   size_t salt_len, unsigned iterations, uint8_t* out,
                   size_t out_len) override;
  bool aes_key_unwrap(const uint8_t* kek, size_t kek_len, const uint8_t* in,
                      size_t in_len, uint8_t* out) override;
};

// BCryptGenRandom with the system preferred RNG.
bool random_bytes(uint8_t* out, size_t len);

}  // namespace rtlwifi
