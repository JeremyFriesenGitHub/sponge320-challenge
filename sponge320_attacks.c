/*
 * Experiments on reduced-round Sponge-320 that go beyond single attack routes.
 * Learning project: no cryptographer has reviewed Sponge-320; do not protect real data with it.
 *
 * Build: gcc -O3 -march=native -o sponge320_attacks sponge320_attacks.c
 *
 *   ./sponge320_attacks differential ROUNDS D0 D1 D2 D3 D4 E0 E1 E2 E3 E4 LOG2_PAIRS SEED
 *       How often random input pairs with XOR difference D leave ROUNDS rounds of P with
 *       difference E: the differential's real probability, summed over every route from D to E.
 *   ./sponge320_attacks linear ROUNDS A0 A1 A2 A3 A4 B0 B1 B2 B3 B4 LOG2_SAMPLES SEED
 *       Correlation between the parity of (input AND A) and of (output AND B), summed over
 *       every linear route between the two masks. Prints the sum of +1/-1 agreements.
 *   ./sponge320_attacks cube ROUNDS DIMENSION CUBES KEYS SEED MODE
 *       Cube tests on the ROUNDS-round initialization (state IV, K0, K1, N0, N1, then P).
 *       For each cube of DIMENSION nonce bits, XORs the first keystream word over all
 *       2^DIMENSION nonces, once for each of KEYS random keys, and counts the output bits
 *       whose sum is the same for every key. MODE picks the cube bits: random, n0low (the
 *       lowest bits of N0) or n1low (the lowest bits of N1).
 *   ./sponge320_attacks rotational ROUNDS LOG2_SAMPLES SEED
 *       How often rotating every input word left by one rotates every output word left by
 *       one, without and with the round constants.
 *
 * Words are hex, without 0x. Results are printed as JSON.
 */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t rng_state;

static inline uint64_t next_random(void) {                  /* splitmix64 */
    uint64_t z = (rng_state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static inline uint64_t rotate_left(uint64_t value, int amount) {
    return (value << amount) | (value >> (64 - amount));
}

/* the first num_rounds rounds of P; the constants can be left out for the rotational test */
static inline void rounds(uint64_t w[5], int num_rounds, int with_constants) {
    for (int round = 0; round < num_rounds; round++) {
        w[0] += w[1]; w[3] = rotate_left(w[3] ^ w[0], 39);
        w[1] += w[2]; w[4] = rotate_left(w[4] ^ w[1], 11);
        w[2] += w[3]; w[0] = rotate_left(w[0] ^ w[2], 7);
        w[3] += w[4]; w[1] = rotate_left(w[1] ^ w[3], 44);
        w[4] += w[0]; w[2] = rotate_left(w[2] ^ w[4], 58);
        if (with_constants) w[0] ^= 0x9E3779B97F4A7C15ULL * (uint64_t)(round + 1);
    }
}

static int usage(void) {
    fprintf(stderr, "usage: see the comment at the top of sponge320_attacks.c\n");
    return 2;
}

static void parse_words(char **arguments, uint64_t words[5]) {
    for (int i = 0; i < 5; i++) words[i] = strtoull(arguments[i], NULL, 16);
}

static int run_differential(int argc, char **argv) {
    if (argc != 15) return usage();
    int num_rounds = atoi(argv[2]), log2_pairs = atoi(argv[13]);
    uint64_t input_difference[5], output_difference[5];
    parse_words(argv + 3, input_difference);
    parse_words(argv + 8, output_difference);
    rng_state = strtoull(argv[14], NULL, 10);
    if (num_rounds < 1 || log2_pairs < 1 || log2_pairs > 40) return usage();
    uint64_t pairs = 1ULL << log2_pairs, hits = 0;
    for (uint64_t i = 0; i < pairs; i++) {
        uint64_t a[5], b[5];
        for (int j = 0; j < 5; j++) { a[j] = next_random(); b[j] = a[j] ^ input_difference[j]; }
        rounds(a, num_rounds, 1);
        rounds(b, num_rounds, 1);
        hits += ((a[0] ^ b[0]) == output_difference[0]) & ((a[1] ^ b[1]) == output_difference[1])
              & ((a[2] ^ b[2]) == output_difference[2]) & ((a[3] ^ b[3]) == output_difference[3])
              & ((a[4] ^ b[4]) == output_difference[4]);
    }
    printf("{\"pairs\": %" PRIu64 ", \"hits\": %" PRIu64 "}\n", pairs, hits);
    return 0;
}

static int run_linear(int argc, char **argv) {
    if (argc != 15) return usage();
    int num_rounds = atoi(argv[2]), log2_samples = atoi(argv[13]);
    uint64_t input_mask[5], output_mask[5];
    parse_words(argv + 3, input_mask);
    parse_words(argv + 8, output_mask);
    rng_state = strtoull(argv[14], NULL, 10);
    if (num_rounds < 1 || log2_samples < 1 || log2_samples > 40) return usage();
    uint64_t samples = 1ULL << log2_samples;
    int64_t total = 0;
    for (uint64_t i = 0; i < samples; i++) {
        uint64_t x[5], masked = 0;
        for (int j = 0; j < 5; j++) { x[j] = next_random(); masked ^= x[j] & input_mask[j]; }
        rounds(x, num_rounds, 1);
        for (int j = 0; j < 5; j++) masked ^= x[j] & output_mask[j];
        total += 1 - 2 * __builtin_parityll(masked);
    }
    printf("{\"samples\": %" PRIu64 ", \"sum\": %" PRId64 "}\n", samples, total);
    return 0;
}

static int run_cube(int argc, char **argv) {
    if (argc != 8) return usage();
    int num_rounds = atoi(argv[2]), dimension = atoi(argv[3]), cubes = atoi(argv[4]), keys = atoi(argv[5]);
    rng_state = strtoull(argv[6], NULL, 10);
    const char *mode = argv[7];
    if (num_rounds < 1 || dimension < 1 || dimension > 40 || cubes < 1 || keys < 2 || keys > 64) return usage();
    if (strcmp(mode, "random") && strcmp(mode, "n0low") && strcmp(mode, "n1low")) return usage();
    uint64_t initial_value = ((uint64_t)128 << 56) | ((uint64_t)64 << 48) | ((uint64_t)num_rounds << 40);
    printf("[");
    for (int c = 0; c < cubes; c++) {
        /* nonce bit positions: 0-63 are N0 (word 3), 64-127 are N1 (word 4) */
        int positions[40];
        uint64_t in_cube[2] = {0, 0};
        for (int i = 0; i < dimension; ) {
            int p;
            if (!strcmp(mode, "random")) p = (int)(next_random() % 128);
            else p = (!strcmp(mode, "n0low") ? 0 : 64) + i;
            if (in_cube[p / 64] >> (p % 64) & 1) continue;
            in_cube[p / 64] |= 1ULL << (p % 64);
            positions[i++] = p;
        }
        uint64_t base0 = next_random() & ~in_cube[0], base1 = next_random() & ~in_cube[1];
        uint64_t first_sum = 0, same_for_every_key = ~0ULL, zero_for_every_key = ~0ULL;
        for (int k = 0; k < keys; k++) {
            uint64_t key0 = next_random(), key1 = next_random(), nonce0 = base0, nonce1 = base1, sum = 0;
            for (uint64_t v = 0; ; v++) {                  /* visit the cube in Gray-code order */
                uint64_t w[5] = {initial_value, key0, key1, nonce0, nonce1};
                rounds(w, num_rounds, 1);
                sum ^= w[0];
                if (v + 1 == (1ULL << dimension)) break;
                int p = positions[__builtin_ctzll(v + 1)];
                if (p < 64) nonce0 ^= 1ULL << p; else nonce1 ^= 1ULL << (p - 64);
            }
            if (k == 0) first_sum = sum;
            same_for_every_key &= ~(sum ^ first_sum);
            zero_for_every_key &= ~sum;
        }
        printf("%s{\"same_for_every_key\": %d, \"zero_for_every_key\": %d}", c ? ", " : "",
               __builtin_popcountll(same_for_every_key), __builtin_popcountll(zero_for_every_key));
        fflush(stdout);
    }
    printf("]\n");
    return 0;
}

static int run_rotational(int argc, char **argv) {
    if (argc != 5) return usage();
    int num_rounds = atoi(argv[2]), log2_samples = atoi(argv[3]);
    rng_state = strtoull(argv[4], NULL, 10);
    if (num_rounds < 1 || log2_samples < 1 || log2_samples > 40) return usage();
    uint64_t samples = 1ULL << log2_samples, hits[2] = {0, 0};
    for (uint64_t i = 0; i < samples; i++) {
        uint64_t x[5];
        for (int j = 0; j < 5; j++) x[j] = next_random();
        for (int with_constants = 0; with_constants < 2; with_constants++) {
            uint64_t a[5], b[5];
            for (int j = 0; j < 5; j++) { a[j] = x[j]; b[j] = rotate_left(x[j], 1); }
            rounds(a, num_rounds, with_constants);
            rounds(b, num_rounds, with_constants);
            int kept = 1;
            for (int j = 0; j < 5; j++) kept &= rotate_left(a[j], 1) == b[j];
            hits[with_constants] += (uint64_t)kept;
        }
    }
    printf("{\"samples\": %" PRIu64 ", \"without_constants\": %" PRIu64 ", \"with_constants\": %" PRIu64 "}\n",
           samples, hits[0], hits[1]);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return usage();
    if (!strcmp(argv[1], "differential")) return run_differential(argc, argv);
    if (!strcmp(argv[1], "linear")) return run_linear(argc, argv);
    if (!strcmp(argv[1], "cube")) return run_cube(argc, argv);
    if (!strcmp(argv[1], "rotational")) return run_rotational(argc, argv);
    return usage();
}
