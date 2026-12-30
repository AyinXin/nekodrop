// SPDX-License-Identifier: GPL-2.0-only
#include "win_crypto.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>

#include <cstring>
#include <vector>

namespace rtlwifi {
namespace {

bool nt_ok(NTSTATUS s) { return s >= 0; }

struct Alg {
  BCRYPT_ALG_HANDLE h = nullptr;
  ~Alg() { if (h) BCryptCloseAlgorithmProvider(h, 0); }
};

bool open_alg(Alg& a, LPCWSTR id, ULONG flags) {
  return nt_ok(BCryptOpenAlgorithmProvider(&a.h, id, nullptr, flags));
}

// One AES-ECB decrypt of a single 16-byte block, for RFC 3394 unwrap.
bool aes_ecb_decrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
  Alg alg;
  if (!open_alg(alg, BCRYPT_AES_ALGORITHM, 0)) return false;
  if (!nt_ok(BCryptSetProperty(alg.h, BCRYPT_CHAINING_MODE,
                              (PUCHAR)BCRYPT_CHAIN_MODE_ECB,
                              sizeof(BCRYPT_CHAIN_MODE_ECB), 0)))
    return false;
  BCRYPT_KEY_HANDLE key_h = nullptr;
  if (!nt_ok(BCryptGenerateSymmetricKey(alg.h, &key_h, nullptr, 0,
                                        (PUCHAR)key, 16, 0)))
    return false;
  ULONG written = 0;
  const NTSTATUS st = BCryptDecrypt(key_h, (PUCHAR)in, 16, nullptr, nullptr, 0,
                                    out, 16, &written, 0);
  BCryptDestroyKey(key_h);
  return nt_ok(st) && written == 16;
}

// One AES-ECB encrypt of a single 16-byte block, for RFC 3394 wrap.
bool aes_ecb_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
  Alg alg;
  if (!open_alg(alg, BCRYPT_AES_ALGORITHM, 0)) return false;
  if (!nt_ok(BCryptSetProperty(alg.h, BCRYPT_CHAINING_MODE,
                              (PUCHAR)BCRYPT_CHAIN_MODE_ECB,
                              sizeof(BCRYPT_CHAIN_MODE_ECB), 0)))
    return false;
  BCRYPT_KEY_HANDLE key_h = nullptr;
  if (!nt_ok(BCryptGenerateSymmetricKey(alg.h, &key_h, nullptr, 0,
                                        (PUCHAR)key, 16, 0)))
    return false;
  ULONG written = 0;
  const NTSTATUS st = BCryptEncrypt(key_h, (PUCHAR)in, 16, nullptr, nullptr, 0,
                                    out, 16, &written, 0);
  BCryptDestroyKey(key_h);
  return nt_ok(st) && written == 16;
}

}  // namespace

bool random_bytes(uint8_t* out, size_t len) {
  if (!out || !len) return false;
  return nt_ok(BCryptGenRandom(nullptr, out, (ULONG)len,
                               BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

bool WinCrypto::aes_ccm(bool encrypt, const uint8_t key[16],
                        const uint8_t nonce[13], const uint8_t* aad,
                        size_t aad_len, const uint8_t* in, size_t in_len,
                        uint8_t* out, uint8_t* tag) {
  Alg alg;
  if (!open_alg(alg, BCRYPT_AES_ALGORITHM, 0)) return false;
  if (!nt_ok(BCryptSetProperty(alg.h, BCRYPT_CHAINING_MODE,
                              (PUCHAR)BCRYPT_CHAIN_MODE_CCM,
                              sizeof(BCRYPT_CHAIN_MODE_CCM), 0)))
    return false;
  BCRYPT_KEY_HANDLE key_h = nullptr;
  if (!nt_ok(BCryptGenerateSymmetricKey(alg.h, &key_h, nullptr, 0,
                                        (PUCHAR)key, 16, 0)))
    return false;
  // Single-shot calls only: pbMacContext must stay NULL here (it carries the
  // intermediate MAC of a MULTI-call stream; non-NULL on one call fails with
  // STATUS_INVALID_PARAMETER and would silently kill the whole data plane).
  UCHAR dummy = 0;
  BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
  BCRYPT_INIT_AUTH_MODE_INFO(info);
  info.pbNonce = (PUCHAR)nonce;
  info.cbNonce = 13;
  info.pbAuthData = (PUCHAR)aad;
  info.cbAuthData = (ULONG)aad_len;
  info.pbTag = tag;
  info.cbTag = 8;
  PUCHAR src = (PUCHAR)(in && in_len ? in : &dummy);
  PUCHAR dst = out ? out : &dummy;
  ULONG written = 0;
  NTSTATUS st;
  if (encrypt)
    st = BCryptEncrypt(key_h, src, (ULONG)in_len, &info, nullptr, 0, dst,
                       (ULONG)in_len, &written, 0);
  else
    st = BCryptDecrypt(key_h, src, (ULONG)in_len, &info, nullptr, 0, dst,
                       (ULONG)in_len, &written, 0);
  BCryptDestroyKey(key_h);
  return nt_ok(st) && written == (ULONG)in_len;
}

bool WinCrypto::hmac_sha1(const uint8_t* key, size_t key_len,
                          const uint8_t* data, size_t data_len,
                          uint8_t out[20]) {
  Alg alg;
  if (!open_alg(alg, BCRYPT_SHA1_ALGORITHM, BCRYPT_ALG_HANDLE_HMAC_FLAG)) return false;
  BCRYPT_HASH_HANDLE hash = nullptr;
  if (!nt_ok(BCryptCreateHash(alg.h, &hash, nullptr, 0, (PUCHAR)key,
                              (ULONG)key_len, 0)))
    return false;
  NTSTATUS st = BCryptHashData(hash, (PUCHAR)data, (ULONG)data_len, 0);
  if (nt_ok(st)) st = BCryptFinishHash(hash, out, 20, 0);
  BCryptDestroyHash(hash);
  return nt_ok(st);
}

bool WinCrypto::pbkdf2_sha1(const char* passphrase, const uint8_t* salt,
                            size_t salt_len, unsigned iterations, uint8_t* out,
                            size_t out_len) {
  if (!passphrase) return false;
  Alg alg;
  if (!open_alg(alg, BCRYPT_SHA1_ALGORITHM, BCRYPT_ALG_HANDLE_HMAC_FLAG)) return false;
  const size_t pw_len = std::strlen(passphrase);
  return nt_ok(BCryptDeriveKeyPBKDF2(alg.h, (PUCHAR)passphrase, (ULONG)pw_len,
                                     (PUCHAR)salt, (ULONG)salt_len, iterations,
                                     out, (ULONG)out_len, 0));
}

bool WinCrypto::aes_key_unwrap(const uint8_t* kek, size_t kek_len,
                               const uint8_t* in, size_t in_len, uint8_t* out) {
  if (kek_len != 16 || !in || !in_len || (in_len % 8) != 0 || in_len < 16) return false;
  const size_t n = in_len / 8 - 1;
  uint8_t a[8];
  std::memcpy(a, in, 8);
  std::vector<uint8_t> r(in_len - 8);
  std::memcpy(r.data(), in + 8, r.size());
  for (int j = 5; j >= 0; j--) {
    for (size_t i = n; i >= 1; i--) {
      uint8_t block[16], plain[16];
      std::memcpy(block, a, 8);
      std::memcpy(block + 8, r.data() + (i - 1) * 8, 8);
      if (!aes_ecb_decrypt(kek, block, plain)) return false;
      const uint64_t t = (uint64_t)n * (uint64_t)j + i;
      std::memcpy(a, plain, 8);
      for (int k = 0; k < 8; k++) {
        const uint8_t tv = (uint8_t)((t >> (56 - 8 * k)) & 0xff);
        a[k] ^= tv;
      }
      std::memcpy(r.data() + (i - 1) * 8, plain + 8, 8);
    }
  }
  static const uint8_t iv[8] = {0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6};
  if (std::memcmp(a, iv, 8) != 0) return false;
  std::memcpy(out, r.data(), r.size());
  return true;
}

bool aes_key_wrap(const uint8_t kek[16], const uint8_t* in, size_t in_len,
                  uint8_t* out, size_t out_cap) {
  if (!in || !out || in_len == 0 || (in_len % 8) != 0 || out_cap < in_len + 8)
    return false;
  const size_t n = in_len / 8;
  uint8_t a[8] = {0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6};
  std::vector<uint8_t> r(in_len);
  std::memcpy(r.data(), in, in_len);
  for (size_t j = 0; j < 6; j++) {
    for (size_t i = 0; i < n; i++) {
      uint8_t block[16], cipher[16];
      std::memcpy(block, a, 8);
      std::memcpy(block + 8, r.data() + i * 8, 8);
      if (!aes_ecb_encrypt(kek, block, cipher)) return false;
      const uint64_t t = (uint64_t)n * (uint64_t)j + (uint64_t)i + 1;
      for (int k = 0; k < 8; k++) {
        const uint8_t tv = (uint8_t)((t >> (56 - 8 * k)) & 0xff);
        a[k] = (uint8_t)(cipher[k] ^ tv);
      }
      std::memcpy(r.data() + i * 8, cipher + 8, 8);
    }
  }
  std::memcpy(out, a, 8);
  std::memcpy(out + 8, r.data(), in_len);
  return true;
}

}  // namespace rtlwifi
