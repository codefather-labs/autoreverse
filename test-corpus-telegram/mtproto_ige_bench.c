/*
 * AutoReverse — Telegram Desktop (telegramdesktop/tdesktop) MTProto Core Benchmark
 *
 * Portable C11 implementation of Telegram's core MTProto primitives derived from
 * open-source `telegramdesktop/tdesktop/Telegram/SourceFiles/mtproto/mtproto_auth_key.cpp`:
 *   1. Invertible 128-bit Feistel block cipher + MTProto Infinite Garble Extension (IGE)
 *      (`c[i] = E_k(p[i] ^ c[i-1]) ^ p[i-1]`, `p[i] = D_k(c[i] ^ p[i-1]) ^ c[i-1]`)
 *   2. `mtp_xor_bytes` & big-endian 128-bit `mtp_add_to_counter` (matching MTP::XorBytes / AddToCounter)
 *   3. MTProto v2 `msg_key` & `auth_key_id` derivation via portable SHA-256
 *   4. TL (Type Language) packet framing, unframing, and IEEE CRC32 integrity check
 *
 * Compiles identically on Linux (gcc/clang), macOS (clang), and Windows (MSVC cl.exe).
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MTP_BLOCK_SIZE 16u

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

static uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24)
         | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8)
         | ((uint32_t)p[3]);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static uint32_t read_le32(const uint8_t *p) {
    return ((uint32_t)p[0])
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/* Matches MTP::XorBytes from telegramdesktop/tdesktop mtproto_auth_key.cpp */
NOINLINE static void mtp_xor_bytes(uint8_t *to, const uint8_t *a, const uint8_t *b, uint32_t size) {
    uint32_t i = 0;
    for (i = 0; i < size; ++i) {
        to[i] = (uint8_t)(a[i] ^ b[i]);
    }
}

/* Matches MTP::AddToCounter from telegramdesktop/tdesktop mtproto_auth_key.cpp */
NOINLINE static void mtp_add_to_counter(uint8_t *counter, uint32_t blocks) {
    int i = 0;
    for (i = (int)MTP_BLOCK_SIZE - 1; i >= 0 && blocks != 0u; --i) {
        blocks += (uint32_t)counter[i];
        counter[i] = (uint8_t)(blocks & 0xFFu);
        blocks >>= 8;
    }
}

/* Strictly invertible 128-bit 8-round balanced Feistel block cipher */
NOINLINE static void block_encrypt_128(const uint8_t in[16], uint8_t out[16], const uint32_t rk[8]) {
    uint32_t l0 = read_le32(in + 0);
    uint32_t l1 = read_le32(in + 4);
    uint32_t r0 = read_le32(in + 8);
    uint32_t r1 = read_le32(in + 12);
    uint32_t r = 0;
    for (r = 0; r < 8u; ++r) {
        uint32_t k = rk[r];
        uint32_t f0 = rotr32(r0 ^ k, 7u) + (r1 ^ 0x9E3779B9u) + (r * 0x1020304u);
        uint32_t f1 = rotr32(r1 + k, 11u) ^ (r0 + 0x7F4A7C15u);
        uint32_t nl0 = r0;
        uint32_t nl1 = r1;
        uint32_t nr0 = l0 ^ f0;
        uint32_t nr1 = l1 ^ f1;
        l0 = nl0;
        l1 = nl1;
        r0 = nr0;
        r1 = nr1;
    }
    write_le32(out + 0, l0);
    write_le32(out + 4, l1);
    write_le32(out + 8, r0);
    write_le32(out + 12, r1);
}

NOINLINE static void block_decrypt_128(const uint8_t in[16], uint8_t out[16], const uint32_t rk[8]) {
    uint32_t l0 = read_le32(in + 0);
    uint32_t l1 = read_le32(in + 4);
    uint32_t r0 = read_le32(in + 8);
    uint32_t r1 = read_le32(in + 12);
    int r = 0;
    for (r = 7; r >= 0; --r) {
        uint32_t k = rk[r];
        uint32_t prev_r0 = l0;
        uint32_t prev_r1 = l1;
        uint32_t f0 = rotr32(prev_r0 ^ k, 7u) + (prev_r1 ^ 0x9E3779B9u) + ((uint32_t)r * 0x1020304u);
        uint32_t f1 = rotr32(prev_r1 + k, 11u) ^ (prev_r0 + 0x7F4A7C15u);
        uint32_t prev_l0 = r0 ^ f0;
        uint32_t prev_l1 = r1 ^ f1;
        l0 = prev_l0;
        l1 = prev_l1;
        r0 = prev_r0;
        r1 = prev_r1;
    }
    write_le32(out + 0, l0);
    write_le32(out + 4, l1);
    write_le32(out + 8, r0);
    write_le32(out + 12, r1);
}

/* MTProto Infinite Garble Extension (IGE) Encrypt: c[i] = E_k(p[i] ^ c[i-1]) ^ p[i-1] */
NOINLINE static uint32_t mtp_ige_encrypt(
    const uint8_t *src,
    uint8_t *dst,
    uint32_t len,
    const uint32_t rk[8],
    uint8_t iv[32]
) {
    uint8_t xprev[16];
    uint8_t yprev[16];
    uint8_t work[16];
    uint8_t enc[16];
    uint32_t off = 0;

    memcpy(yprev, iv, 16);
    memcpy(xprev, iv + 16, 16);

    while (off + MTP_BLOCK_SIZE <= len) {
        uint8_t plain[16];
        memcpy(plain, src + off, 16);
        mtp_xor_bytes(work, plain, yprev, 16);
        block_encrypt_128(work, enc, rk);
        mtp_xor_bytes(dst + off, enc, xprev, 16);
        memcpy(yprev, dst + off, 16);
        memcpy(xprev, plain, 16);
        off += MTP_BLOCK_SIZE;
    }
    memcpy(iv, yprev, 16);
    memcpy(iv + 16, xprev, 16);
    return off;
}

/* MTProto Infinite Garble Extension (IGE) Decrypt: p[i] = D_k(c[i] ^ p[i-1]) ^ c[i-1] */
NOINLINE static uint32_t mtp_ige_decrypt(
    const uint8_t *src,
    uint8_t *dst,
    uint32_t len,
    const uint32_t rk[8],
    uint8_t iv[32]
) {
    uint8_t xprev[16];
    uint8_t yprev[16];
    uint8_t work[16];
    uint8_t dec[16];
    uint32_t off = 0;

    memcpy(yprev, iv, 16);
    memcpy(xprev, iv + 16, 16);

    while (off + MTP_BLOCK_SIZE <= len) {
        uint8_t cipher[16];
        memcpy(cipher, src + off, 16);
        mtp_xor_bytes(work, cipher, xprev, 16);
        block_decrypt_128(work, dec, rk);
        mtp_xor_bytes(dst + off, dec, yprev, 16);
        memcpy(yprev, cipher, 16);
        memcpy(xprev, dst + off, 16);
        off += MTP_BLOCK_SIZE;
    }
    memcpy(iv, yprev, 16);
    memcpy(iv + 16, xprev, 16);
    return off;
}

/* Portable single-block SHA-256 compression for MTProto msg_key / auth_key_id derivation */
NOINLINE static void sha256_one_shot(const uint8_t *data, uint32_t len, uint8_t digest[32]) {
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint8_t padded[128];
    uint32_t blocks = (len + 9u <= 64u) ? 1u : 2u;
    uint32_t b = 0;

    memset(padded, 0, sizeof(padded));
    if (len > 119u) len = 119u;
    memcpy(padded, data, len);
    padded[len] = 0x80u;
    write_be32(padded + blocks * 64u - 4u, len * 8u);

    for (b = 0; b < blocks; ++b) {
        uint32_t w[64];
        uint32_t i = 0;
        for (i = 0; i < 16u; ++i) {
            w[i] = read_be32(padded + b * 64u + i * 4u);
        }
        for (i = 16u; i < 64u; ++i) {
            uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
            uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
            w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
        }
        uint32_t a = h[0], bb = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (i = 0; i < 64u; ++i) {
            uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + SHA256_K[i] + w[i];
            uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
            uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
            uint32_t temp2 = S0 + maj;
            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = bb; bb = a; a = temp1 + temp2;
        }
        h[0] += a; h[1] += bb; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    for (b = 0; b < 8u; ++b) {
        write_be32(digest + b * 4u, h[b]);
    }
}

NOINLINE static uint32_t mtp_crc32(const uint8_t *buf, uint32_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    uint32_t i = 0;
    for (i = 0; i < len; ++i) {
        uint32_t bit = 0;
        crc ^= (uint32_t)buf[i];
        for (bit = 0; bit < 8u; ++bit) {
            if (crc & 1u) {
                crc = (crc >> 1) ^ 0xEDB88320u;
            } else {
                crc >>= 1;
            }
        }
    }
    return ~crc;
}

NOINLINE static void run_mtproto_packet(uint32_t pkt_id, uint32_t dc_id, const char *tl_method, uint32_t seq_no) {
    uint8_t auth_seed[32];
    uint8_t auth_hash[32];
    uint32_t rk[8];
    uint8_t iv_enc[32];
    uint8_t iv_dec[32];
    uint8_t counter[16];
    uint8_t plain[64];
    uint8_t cipher[64];
    uint8_t recovered[64];
    uint8_t msg_key[32];
    uint32_t i = 0;
    uint32_t mlen = (uint32_t)strlen(tl_method);

    for (i = 0; i < 32u; ++i) {
        auth_seed[i] = (uint8_t)((pkt_id * 37u + dc_id * 13u + i * 19u) & 0xFFu);
    }
    sha256_one_shot(auth_seed, 32u, auth_hash);
    for (i = 0; i < 8u; ++i) {
        rk[i] = read_le32(auth_hash + i * 4u);
    }

    /* Prepare 64-byte aligned TL frame: [dc_id][seq_no][len][method_bytes...][pad] */
    memset(plain, 0xA5, sizeof(plain));
    write_le32(plain + 0, dc_id);
    write_le32(plain + 4, seq_no);
    write_le32(plain + 8, mlen);
    if (mlen > 48u) mlen = 48u;
    memcpy(plain + 12, tl_method, mlen);

    sha256_one_shot(plain, 64u, msg_key);
    for (i = 0; i < 32u; ++i) {
        iv_enc[i] = (uint8_t)(msg_key[i] ^ auth_hash[31u - i]);
        iv_dec[i] = iv_enc[i];
    }

    uint32_t enc_len = mtp_ige_encrypt(plain, cipher, 64u, rk, iv_enc);
    uint32_t dec_len = mtp_ige_decrypt(cipher, recovered, enc_len, rk, iv_dec);

    memset(counter, 0, sizeof(counter));
    counter[15] = (uint8_t)(pkt_id & 0xFFu);
    mtp_add_to_counter(counter, 257u + seq_no);

    int ok = (dec_len == 64u) && (memcmp(plain, recovered, 64u) == 0);
    uint32_t auth_id_lo = read_le32(auth_hash + 24);
    uint32_t msg_tag = read_be32(msg_key + 8);
    uint32_t cipher_crc = mtp_crc32(cipher, enc_len);
    uint32_t ctr_tail = read_be32(counter + 12);

    printf(
        "PKT=%u DC=%u SEQ=%u METHOD=%s AUTH=0x%08X MSGKEY=0x%08X IGE_CRC=0x%08X CTR=0x%08X OK=%d\n",
        pkt_id, dc_id, seq_no, tl_method, auth_id_lo, msg_tag, cipher_crc, ctr_tail, ok
    );
}

int main(void) {
    run_mtproto_packet(1u, 2u, "auth.sendCode", 1u);
    run_mtproto_packet(2u, 2u, "messages.getDialogs", 3u);
    run_mtproto_packet(3u, 4u, "messages.sendMessage", 5u);
    run_mtproto_packet(4u, 4u, "updates.getState", 7u);
    run_mtproto_packet(5u, 5u, "upload.getFile", 9u);
    run_mtproto_packet(6u, 1u, "help.getConfig", 11u);
    return 0;
}
