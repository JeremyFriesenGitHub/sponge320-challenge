/*
 * Sponge-320, second implementation in C, written from the spec to cross-check the Python one.
 * Learning project: no cryptographer has reviewed it; do not protect real data with it.
 *
 * Build: gcc -O3 -march=native -o sponge320 sponge320.c
 * Run:   ./sponge320          (prints the test vectors, checks round trips and tampering, measures speed)
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define NUM_ROUNDS 32
static const int ROTATIONS[5] = {39, 11, 7, 44, 58};

#define RATE_BYTES 8
#define INITIAL_VALUE (((uint64_t)128 << 56) | ((uint64_t)64 << 48) | ((uint64_t)NUM_ROUNDS << 40))

static inline uint64_t rotate_left(uint64_t value, int amount) {
    return (value << amount) | (value >> (64 - amount));
}

static void permute(uint64_t w[5]) {
    for (int round = 0; round < NUM_ROUNDS; round++) {
        for (int k = 0; k < 5; k++) {
            int x = k, y = (k + 1) % 5, z = (k + 3) % 5;
            w[x] += w[y];
            w[z] = rotate_left(w[z] ^ w[x], ROTATIONS[k]);
        }
        w[0] ^= 0x9E3779B97F4A7C15ULL * (uint64_t)(round + 1);
    }
}

static uint64_t load64(const uint8_t *bytes) {
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) value = (value << 8) | bytes[i];
    return value;
}

static void store64(uint8_t *bytes, uint64_t value) {
    for (int i = 7; i >= 0; i--) { bytes[i] = (uint8_t)value; value >>= 8; }
}

/* the last, partial block (0-7 bytes) with 10* padding */
static uint64_t load_padded(const uint8_t *bytes, size_t length) {
    uint8_t block[8] = {0};
    if (length) memcpy(block, bytes, length);
    block[length] = 0x80;
    return load64(block);
}

static void start(uint64_t w[5], const uint8_t key[16], const uint8_t nonce[16],
                  const uint8_t *header, size_t header_length) {
    uint64_t key0 = load64(key), key1 = load64(key + 8);
    w[0] = INITIAL_VALUE; w[1] = key0; w[2] = key1; w[3] = load64(nonce); w[4] = load64(nonce + 8);
    permute(w);
    w[3] ^= key0; w[4] ^= key1;
    if (header_length) {
        while (header_length >= RATE_BYTES) {
            w[0] ^= load64(header); permute(w);
            header += RATE_BYTES; header_length -= RATE_BYTES;
        }
        w[0] ^= load_padded(header, header_length); permute(w);
    }
    w[4] ^= 1;
}

static void finish(uint64_t w[5], const uint8_t key[16], uint8_t tag[16]) {
    uint64_t key0 = load64(key), key1 = load64(key + 8);
    w[1] ^= key0; w[2] ^= key1;
    permute(w);
    store64(tag, w[3] ^ key0);
    store64(tag + 8, w[4] ^ key1);
}

void sponge320_encrypt(const uint8_t key[16], const uint8_t nonce[16],
                       const uint8_t *header, size_t header_length,
                       const uint8_t *plaintext, size_t length, uint8_t *ciphertext, uint8_t tag[16]) {
    uint64_t w[5];
    start(w, key, nonce, header, header_length);
    while (length >= RATE_BYTES) {
        w[0] ^= load64(plaintext);
        store64(ciphertext, w[0]);
        permute(w);
        plaintext += RATE_BYTES; ciphertext += RATE_BYTES; length -= RATE_BYTES;
    }
    w[0] ^= load_padded(plaintext, length);
    uint8_t block[8];
    store64(block, w[0]);
    if (length) memcpy(ciphertext, block, length);
    finish(w, key, tag);
}

/* Returns 0 and writes the plaintext if the tag is right. Otherwise returns -1 and zeroes the
   plaintext buffer, so a caller that forgets to check still never sees unverified plaintext. */
int sponge320_decrypt(const uint8_t key[16], const uint8_t nonce[16],
                      const uint8_t *header, size_t header_length,
                      const uint8_t *ciphertext, size_t length, uint8_t *plaintext, const uint8_t tag[16]) {
    uint64_t w[5];
    size_t total_length = length;
    start(w, key, nonce, header, header_length);
    uint8_t *output = plaintext;
    while (length >= RATE_BYTES) {
        uint64_t cipher_block = load64(ciphertext);
        store64(output, w[0] ^ cipher_block);
        w[0] = cipher_block;
        permute(w);
        ciphertext += RATE_BYTES; output += RATE_BYTES; length -= RATE_BYTES;
    }
    uint8_t block[8];
    store64(block, w[0]);
    for (size_t i = 0; i < length; i++) output[i] = block[i] ^ ciphertext[i];
    w[0] ^= load_padded(output, length);
    uint8_t expected[16];
    finish(w, key, expected);
    uint8_t difference = 0;
    for (int i = 0; i < 16; i++) difference |= expected[i] ^ tag[i];   /* every byte, no early exit */
    if (difference) {
        if (total_length) memset(plaintext, 0, total_length);
        return -1;
    }
    return 0;
}

static void print_hex(const char *label, const uint8_t *bytes, size_t length) {
    printf("%s=", label);
    for (size_t i = 0; i < length; i++) printf("%02x", bytes[i]);
}

int main(void) {
    /* test vector inputs: the same four as in sponge320.py */
    uint8_t key_counting[16], nonce_counting[16], key_ones[16], nonce_zeros[16];
    for (int i = 0; i < 16; i++) { key_counting[i] = (uint8_t)i; nonce_counting[i] = (uint8_t)(16 + i); }
    memset(key_ones, 0xff, 16); memset(nonce_zeros, 0, 16);
    uint8_t counting_32[32], pattern_100[100], header_17[17];
    for (int i = 0; i < 32; i++) counting_32[i] = (uint8_t)i;
    for (int i = 0; i < 100; i++) pattern_100[i] = (uint8_t)(i * 7 + 3);
    for (int i = 0; i < 17; i++) header_17[i] = (uint8_t)(0xa0 + i);
    struct { const uint8_t *key, *nonce, *header; size_t header_length; const uint8_t *plaintext; size_t length; } vectors[] = {
        {key_counting, nonce_counting, (const uint8_t *)"", 0, (const uint8_t *)"", 0},
        {key_counting, nonce_counting, (const uint8_t *)"header", 6, (const uint8_t *)"hello, sponge!", 14},
        {key_counting, nonce_counting, (const uint8_t *)"CAIS2027", 8, counting_32, 32},
        {key_ones, nonce_zeros, header_17, 17, pattern_100, 100},
    };
    for (size_t v = 0; v < sizeof vectors / sizeof vectors[0]; v++) {
        uint8_t ciphertext[128], tag[16], recovered[128];
        sponge320_encrypt(vectors[v].key, vectors[v].nonce, vectors[v].header, vectors[v].header_length,
                          vectors[v].plaintext, vectors[v].length, ciphertext, tag);
        printf("vector %zu: ", v + 1);
        print_hex("ciphertext", ciphertext, vectors[v].length);
        printf(" ");
        print_hex("tag", tag, 16);
        printf("\n");
        if (sponge320_decrypt(vectors[v].key, vectors[v].nonce, vectors[v].header, vectors[v].header_length,
                              ciphertext, vectors[v].length, recovered, tag) != 0 ||
            memcmp(recovered, vectors[v].plaintext, vectors[v].length) != 0) {
            printf("  ROUND TRIP FAILED\n"); return 1;
        }
        tag[0] ^= 1;
        memset(recovered, 0xaa, sizeof recovered);
        if (sponge320_decrypt(vectors[v].key, vectors[v].nonce, vectors[v].header, vectors[v].header_length,
                              ciphertext, vectors[v].length, recovered, tag) == 0) {
            printf("  TAMPERED TAG ACCEPTED\n"); return 1;
        }
        for (size_t i = 0; i < vectors[v].length; i++) {
            if (recovered[i] != 0) { printf("  REFUSED PLAINTEXT NOT WIPED\n"); return 1; }
        }
    }
    printf("round trips, tamper checks and wiping passed\n");

    /* speed: encrypt 16 MiB */
    size_t size = (size_t)16 << 20;
    uint8_t *data = malloc(size), *out = malloc(size), tag[16];
    if (!data || !out) { printf("out of memory\n"); return 1; }
    for (size_t i = 0; i < size; i++) data[i] = (uint8_t)i;
    clock_t begin = clock();
    sponge320_encrypt(key_counting, nonce_counting, NULL, 0, data, size, out, tag);
    double seconds = (double)(clock() - begin) / CLOCKS_PER_SEC;
    printf("speed: %.1f MB/s (16 MiB in %.3f s, check byte %02x)\n", size / seconds / 1e6, seconds, out[size - 1]);
    free(data); free(out);
    return 0;
}
