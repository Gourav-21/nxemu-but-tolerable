// SPDX-FileCopyrightText: Copyright 2026 Eden Emulator Project
// SPDX-License-Identifier: GPL-3.0-or-later

// SPDX-FileCopyrightText: Copyright 2018 yuzu Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#include <algorithm>
#include <array>
#include <cstring>

#if defined(_M_X64) || defined(__x86_64__)
#include <wmmintrin.h>
#ifdef _MSC_VER
#include <intrin.h>
#else
#include <cpuid.h>
#endif
#endif

#include "core/crypto/aes_util.h"
#include "core/crypto/key_manager.h"
#include "common/asserts.h"

namespace Core::Crypto {
namespace {

using NintendoTweak = std::array<u8, 16>;
constexpr std::size_t AesBlockBytes = 16;

NintendoTweak CalculateNintendoTweak(std::size_t sector_id) {
    NintendoTweak out{};
    for (std::size_t i = 0xF; i <= 0xF; --i) {
        out[i] = static_cast<u8>(sector_id & 0xFF);
        sector_id >>= 8;
    }
    return out;
}

constexpr std::array<u8, 256> SBox = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

constexpr std::array<u8, 256> InvSBox = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
};

constexpr std::array<u8, 11> Rcon = {
    0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
};

u8 XTime(u8 x) {
    return static_cast<u8>((x << 1) ^ (((x >> 7) & 1) * 0x1b));
}

u8 Multiply(u8 x, u8 y) {
    return static_cast<u8>(((y & 1) * x) ^ ((y >> 1 & 1) * XTime(x)) ^
                           ((y >> 2 & 1) * XTime(XTime(x))) ^
                           ((y >> 3 & 1) * XTime(XTime(XTime(x)))) ^
                           ((y >> 4 & 1) * XTime(XTime(XTime(XTime(x))))));
}

struct AesKeySchedule {
    alignas(16) std::array<u8, 240> round_key{};
    alignas(16) std::array<u8, 240> dec_round_key{};
    std::size_t nr = 10;

#if defined(_M_X64) || defined(__x86_64__)
#if defined(__GNUC__) || defined(__clang__)
#define NXEMU_AESNI_TARGET __attribute__((target("aes,sse2")))
#else
#define NXEMU_AESNI_TARGET
#endif

    static bool HasAesNi() {
        static const bool supported = []() {
#ifdef _MSC_VER
            int info[4]{};
            __cpuid(info, 1);
            return (info[2] & (1 << 25)) != 0;
#else
            unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
            if (__get_cpuid(1, &eax, &ebx, &ecx, &edx) == 0) {
                return false;
            }
            return (ecx & (1u << 25)) != 0;
#endif
        }();
        return supported;
    }

    NXEMU_AESNI_TARGET void InitAesNiDecryptKeys() {
        const auto* enc = reinterpret_cast<const __m128i*>(round_key.data());
        auto* dec = reinterpret_cast<__m128i*>(dec_round_key.data());
        _mm_storeu_si128(&dec[0], _mm_loadu_si128(&enc[nr]));
        for (std::size_t r = 1; r < nr; ++r) {
            _mm_storeu_si128(&dec[r], _mm_aesimc_si128(_mm_loadu_si128(&enc[nr - r])));
        }
        _mm_storeu_si128(&dec[nr], _mm_loadu_si128(&enc[0]));
    }

    NXEMU_AESNI_TARGET __m128i EncryptBlockNi(__m128i block) const {
        const auto* rk = reinterpret_cast<const __m128i*>(round_key.data());
        block = _mm_xor_si128(block, _mm_loadu_si128(&rk[0]));
        for (std::size_t r = 1; r < nr; ++r) {
            block = _mm_aesenc_si128(block, _mm_loadu_si128(&rk[r]));
        }
        return _mm_aesenclast_si128(block, _mm_loadu_si128(&rk[nr]));
    }

    NXEMU_AESNI_TARGET __m128i DecryptBlockNi(__m128i block) const {
        const auto* drk = reinterpret_cast<const __m128i*>(dec_round_key.data());
        block = _mm_xor_si128(block, _mm_loadu_si128(&drk[0]));
        for (std::size_t r = 1; r < nr; ++r) {
            block = _mm_aesdec_si128(block, _mm_loadu_si128(&drk[r]));
        }
        return _mm_aesdeclast_si128(block, _mm_loadu_si128(&drk[nr]));
    }

    NXEMU_AESNI_TARGET void Encrypt4BlocksNi(__m128i& b0, __m128i& b1, __m128i& b2,
                                             __m128i& b3) const {
        const auto* rk = reinterpret_cast<const __m128i*>(round_key.data());
        const __m128i k0 = _mm_loadu_si128(&rk[0]);
        b0 = _mm_xor_si128(b0, k0);
        b1 = _mm_xor_si128(b1, k0);
        b2 = _mm_xor_si128(b2, k0);
        b3 = _mm_xor_si128(b3, k0);
        for (std::size_t r = 1; r < nr; ++r) {
            const __m128i kr = _mm_loadu_si128(&rk[r]);
            b0 = _mm_aesenc_si128(b0, kr);
            b1 = _mm_aesenc_si128(b1, kr);
            b2 = _mm_aesenc_si128(b2, kr);
            b3 = _mm_aesenc_si128(b3, kr);
        }
        const __m128i kn = _mm_loadu_si128(&rk[nr]);
        b0 = _mm_aesenclast_si128(b0, kn);
        b1 = _mm_aesenclast_si128(b1, kn);
        b2 = _mm_aesenclast_si128(b2, kn);
        b3 = _mm_aesenclast_si128(b3, kn);
    }
#endif

    void Init(const u8* key, std::size_t key_bytes) {
        const std::size_t nk = key_bytes / 4;
        nr = nk + 6;
        for (std::size_t i = 0; i < nk; ++i) {
            round_key[i * 4 + 0] = key[i * 4 + 0];
            round_key[i * 4 + 1] = key[i * 4 + 1];
            round_key[i * 4 + 2] = key[i * 4 + 2];
            round_key[i * 4 + 3] = key[i * 4 + 3];
        }
        std::array<u8, 4> temp{};
        for (std::size_t i = nk; i < 4 * (nr + 1); ++i) {
            const std::size_t k = (i - 1) * 4;
            temp[0] = round_key[k + 0];
            temp[1] = round_key[k + 1];
            temp[2] = round_key[k + 2];
            temp[3] = round_key[k + 3];
            if (i % nk == 0) {
                const u8 u = temp[0];
                temp[0] = SBox[temp[1]] ^ Rcon[i / nk];
                temp[1] = SBox[temp[2]];
                temp[2] = SBox[temp[3]];
                temp[3] = SBox[u];
            } else if (nk > 6 && (i % nk) == 4) {
                temp[0] = SBox[temp[0]];
                temp[1] = SBox[temp[1]];
                temp[2] = SBox[temp[2]];
                temp[3] = SBox[temp[3]];
            }
            const std::size_t j = i * 4;
            const std::size_t m = (i - nk) * 4;
            round_key[j + 0] = round_key[m + 0] ^ temp[0];
            round_key[j + 1] = round_key[m + 1] ^ temp[1];
            round_key[j + 2] = round_key[m + 2] ^ temp[2];
            round_key[j + 3] = round_key[m + 3] ^ temp[3];
        }
#if defined(_M_X64) || defined(__x86_64__)
        if (HasAesNi()) {
            InitAesNiDecryptKeys();
        }
#endif
    }

    void AddRoundKey(std::size_t round, u8 state[16]) const {
        const std::size_t base = round * 16;
        for (std::size_t i = 0; i < 16; ++i) {
            state[i] ^= round_key[base + i];
        }
    }

    void EncryptBlock(const u8* in, u8* out) const {
#if defined(_M_X64) || defined(__x86_64__)
        if (HasAesNi()) {
            const __m128i block = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(out), EncryptBlockNi(block));
            return;
        }
#endif
        u8 s[16];
        std::memcpy(s, in, 16);
        AddRoundKey(0, s);

        for (std::size_t round = 1; round <= nr; ++round) {
            for (std::size_t i = 0; i < 16; ++i) {
                s[i] = SBox[s[i]];
            }
            // ShiftRows
            u8 t = s[1];
            s[1] = s[5];
            s[5] = s[9];
            s[9] = s[13];
            s[13] = t;

            std::swap(s[2], s[10]);
            std::swap(s[6], s[14]);

            t = s[15];
            s[15] = s[11];
            s[11] = s[7];
            s[7] = s[3];
            s[3] = t;

            if (round != nr) {
                for (std::size_t c = 0; c < 4; ++c) {
                    const std::size_t idx = c * 4;
                    const u8 a0 = s[idx + 0];
                    const u8 a1 = s[idx + 1];
                    const u8 a2 = s[idx + 2];
                    const u8 a3 = s[idx + 3];
                    const u8 tmp = a0 ^ a1 ^ a2 ^ a3;
                    s[idx + 0] ^= tmp ^ XTime(a0 ^ a1);
                    s[idx + 1] ^= tmp ^ XTime(a1 ^ a2);
                    s[idx + 2] ^= tmp ^ XTime(a2 ^ a3);
                    s[idx + 3] ^= tmp ^ XTime(a3 ^ a0);
                }
            }
            AddRoundKey(round, s);
        }
        std::memcpy(out, s, 16);
    }

    void DecryptBlock(const u8* in, u8* out) const {
#if defined(_M_X64) || defined(__x86_64__)
        if (HasAesNi()) {
            const __m128i block = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(out), DecryptBlockNi(block));
            return;
        }
#endif
        u8 s[16];
        std::memcpy(s, in, 16);
        AddRoundKey(nr, s);

        for (std::size_t round = nr - 1;; --round) {
            // InvShiftRows
            u8 t = s[13];
            s[13] = s[9];
            s[9] = s[5];
            s[5] = s[1];
            s[1] = t;

            std::swap(s[2], s[10]);
            std::swap(s[6], s[14]);

            t = s[3];
            s[3] = s[7];
            s[7] = s[11];
            s[11] = s[15];
            s[15] = t;

            for (std::size_t i = 0; i < 16; ++i) {
                s[i] = InvSBox[s[i]];
            }

            AddRoundKey(round, s);
            if (round == 0) {
                break;
            }

            for (std::size_t c = 0; c < 4; ++c) {
                const std::size_t idx = c * 4;
                const u8 a = s[idx + 0];
                const u8 b = s[idx + 1];
                const u8 cc = s[idx + 2];
                const u8 d = s[idx + 3];
                s[idx + 0] = Multiply(a, 0x0e) ^ Multiply(b, 0x0b) ^ Multiply(cc, 0x0d) ^
                             Multiply(d, 0x09);
                s[idx + 1] = Multiply(a, 0x09) ^ Multiply(b, 0x0e) ^ Multiply(cc, 0x0b) ^
                             Multiply(d, 0x0d);
                s[idx + 2] = Multiply(a, 0x0d) ^ Multiply(b, 0x09) ^ Multiply(cc, 0x0e) ^
                             Multiply(d, 0x0b);
                s[idx + 3] = Multiply(a, 0x0b) ^ Multiply(b, 0x0d) ^ Multiply(cc, 0x09) ^
                             Multiply(d, 0x0e);
            }
        }
        std::memcpy(out, s, 16);
    }
};

void IncrementCounter(std::array<u8, AesBlockBytes>& ctr) {
    for (std::size_t i = AesBlockBytes; i > 0; --i) {
        if (++ctr[i - 1] != 0) {
            break;
        }
    }
}

void MultiplyTweakGF128(std::array<u8, AesBlockBytes>& tweak) {
    u8 carry = 0;
    for (std::size_t i = 0; i < AesBlockBytes; ++i) {
        const u8 next_carry = (tweak[i] >> 7) & 1;
        tweak[i] = static_cast<u8>((tweak[i] << 1) | carry);
        carry = next_carry;
    }
    if (carry != 0) {
        tweak[0] ^= 0x87;
    }
}

} // Anonymous namespace

struct CipherContext {
    Mode mode = Mode::ECB;
    AesKeySchedule key1{};
    AesKeySchedule key2{};
    std::array<u8, AesBlockBytes> iv{};
};

template <typename Key>
AESCipher<Key>::AESCipher(Key key, Mode mode) : ctx(std::make_unique<CipherContext>()) {
    ctx->mode = mode;
    if (mode == Mode::XTS) {
        ASSERT(sizeof(Key) == 0x20);
        ctx->key1.Init(key.data(), 16);
        ctx->key2.Init(key.data() + 16, 16);
    } else {
        ctx->key1.Init(key.data(), sizeof(Key));
    }
}

template <typename Key>
AESCipher<Key>::~AESCipher() = default;

template <typename Key>
void AESCipher<Key>::Transcode(const u8* src, std::size_t size, u8* dest, Op op) const {
    if (size == 0) {
        return;
    }

    if (ctx->mode == Mode::ECB) {
        const std::size_t whole_blocks = size / AesBlockBytes;
        for (std::size_t i = 0; i < whole_blocks; ++i) {
            const std::size_t off = i * AesBlockBytes;
            if (op == Op::Encrypt) {
                ctx->key1.EncryptBlock(src + off, dest + off);
            } else {
                ctx->key1.DecryptBlock(src + off, dest + off);
            }
        }
        const std::size_t tail = size % AesBlockBytes;
        if (tail != 0) {
            std::array<u8, AesBlockBytes> tail_buffer{};
            std::memcpy(tail_buffer.data(), src + whole_blocks * AesBlockBytes, tail);
            if (op == Op::Encrypt) {
                ctx->key1.EncryptBlock(tail_buffer.data(), tail_buffer.data());
            } else {
                ctx->key1.DecryptBlock(tail_buffer.data(), tail_buffer.data());
            }
            std::memcpy(dest + whole_blocks * AesBlockBytes, tail_buffer.data(), tail);
        }
        return;
    }

    if (ctx->mode == Mode::CTR) {
        std::array<u8, AesBlockBytes> counter = ctx->iv;
        std::array<u8, AesBlockBytes> keystream{};
        std::size_t offset = 0;
#if defined(_M_X64) || defined(__x86_64__)
        if (AesKeySchedule::HasAesNi()) {
            while (offset + AesBlockBytes * 4 <= size) {
                __m128i b0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(counter.data()));
                IncrementCounter(counter);
                __m128i b1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(counter.data()));
                IncrementCounter(counter);
                __m128i b2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(counter.data()));
                IncrementCounter(counter);
                __m128i b3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(counter.data()));
                IncrementCounter(counter);

                ctx->key1.Encrypt4BlocksNi(b0, b1, b2, b3);

                b0 = _mm_xor_si128(
                    b0, _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + offset + 0)));
                b1 = _mm_xor_si128(
                    b1, _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + offset + 16)));
                b2 = _mm_xor_si128(
                    b2, _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + offset + 32)));
                b3 = _mm_xor_si128(
                    b3, _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + offset + 48)));

                _mm_storeu_si128(reinterpret_cast<__m128i*>(dest + offset + 0), b0);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(dest + offset + 16), b1);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(dest + offset + 32), b2);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(dest + offset + 48), b3);
                offset += AesBlockBytes * 4;
            }
        }
#endif
        while (offset < size) {
            ctx->key1.EncryptBlock(counter.data(), keystream.data());
            const std::size_t chunk = (std::min)(AesBlockBytes, size - offset);
            for (std::size_t i = 0; i < chunk; ++i) {
                dest[offset + i] = src[offset + i] ^ keystream[i];
            }
            offset += chunk;
            IncrementCounter(counter);
        }
        return;
    }

    if (ctx->mode == Mode::XTS) {
        ASSERT(size % AesBlockBytes == 0);
        std::array<u8, AesBlockBytes> tweak{};
        ctx->key2.EncryptBlock(ctx->iv.data(), tweak.data());

        std::array<u8, AesBlockBytes> buf{};
        for (std::size_t offset = 0; offset < size; offset += AesBlockBytes) {
            for (std::size_t i = 0; i < AesBlockBytes; ++i) {
                buf[i] = src[offset + i] ^ tweak[i];
            }
            if (op == Op::Encrypt) {
                ctx->key1.EncryptBlock(buf.data(), buf.data());
            } else {
                ctx->key1.DecryptBlock(buf.data(), buf.data());
            }
            for (std::size_t i = 0; i < AesBlockBytes; ++i) {
                dest[offset + i] = buf[i] ^ tweak[i];
            }
            MultiplyTweakGF128(tweak);
        }
        return;
    }

    UNREACHABLE();
}

template <typename Key>
void AESCipher<Key>::XTSTranscode(const u8* src, std::size_t size, u8* dest, std::size_t sector_id,
                                  std::size_t sector_size, Op op) {
    ASSERT(size % sector_size == 0 && "XTS decryption size must be a multiple of sector size.");
    for (std::size_t i = 0; i < size; i += sector_size) {
        SetIV(CalculateNintendoTweak(sector_id++));
        Transcode(src + i, sector_size, dest + i, op);
    }
}

template <typename Key>
void AESCipher<Key>::SetIV(std::span<const u8> data) {
    ASSERT(data.size() >= AesBlockBytes);
    std::memcpy(ctx->iv.data(), data.data(), AesBlockBytes);
}

template class AESCipher<Key128>;
template class AESCipher<Key256>;

} // namespace Core::Crypto
