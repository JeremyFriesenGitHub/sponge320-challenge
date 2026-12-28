/* Differential-linear counts on the Track K output word, for every single output bit and every pair of
 * output bits (two-bit masks), with the nonce pairs that the K3 key-recovery attack uses.
 *
 *   sponge320_dl_masks selftest R w0 w1 w2 w3 w4            print P_R of five hex words
 *   sponge320_dl_masks plain R LOGN SEED WORD BIT OUT        random nonces; the pair flips nonce word WORD (0 or 1) at BIT
 *   sponge320_dl_masks condA R LOGN SEED POS WRONG OUT       stage A test at bit POS of Y, right (0) or wrong (1) guess
 *   sponge320_dl_masks condB R LOGN SEED POS VARIANT WRONG OUT   stage B test at bit POS of X
 *
 * SEED picks the test key and the nonces. OUT gets 2^LOGN as one uint64, then a 64x64 uint64 matrix whose
 * entry (i, j) counts the pairs where output bits i and j both differ (the diagonal counts single bits).
 * Build: gcc -O3 -march=native -fopenmp sponge320_dl_masks.c -o sponge320_dl_masks
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _OPENMP
#include <omp.h>
#endif

static uint64_t RC[64];
static inline uint64_t rotl(uint64_t x, int r) { r &= 63; return r ? (x << r) | (x >> (64 - r)) : x; }

static inline void perm(uint64_t w[5], int rounds) {
    for (int t = 0; t < rounds; t++) {
        w[0] += w[1]; w[3] = rotl(w[3] ^ w[0], 39);
        w[1] += w[2]; w[4] = rotl(w[4] ^ w[1], 11);
        w[2] += w[3]; w[0] = rotl(w[0] ^ w[2], 7);
        w[3] += w[4]; w[1] = rotl(w[1] ^ w[3], 44);
        w[4] += w[0]; w[2] = rotl(w[2] ^ w[4], 58);
        w[0] ^= RC[t];
    }
}

static uint64_t splitmix(uint64_t *s) {
    uint64_t z = (*s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}
typedef struct { uint64_t s[4]; } rng_t;
static inline uint64_t next64(rng_t *r) {
    uint64_t *s = r->s, result = rotl(s[1] * 5, 7) * 9, t = s[1] << 17;
    s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3]; s[2] ^= t; s[3] = rotl(s[3], 45);
    return result;
}
static void seed_rng(rng_t *r, uint64_t seed) { for (int i = 0; i < 4; i++) r->s[i] = splitmix(&seed); }

static inline uint64_t first_word(int rounds, uint64_t iv, uint64_t k0, uint64_t k1, uint64_t n0, uint64_t n1) {
    uint64_t w[5] = {iv, k0, k1, n0, n1};
    perm(w, rounds);
    return w[0];
}

static inline uint64_t low_mask(int bits) { return bits >= 64 ? ~0ULL : ((1ULL << bits) - 1); }

int main(int argc, char **argv) {
    for (int i = 0; i < 64; i++) RC[i] = 0x9E3779B97F4A7C15ULL * (uint64_t)(i + 1);
    if (argc < 2) { fprintf(stderr, "usage: see the comment at the top\n"); return 2; }
    const char *mode = argv[1];
    if (!strcmp(mode, "selftest")) {
        int R = atoi(argv[2]);
        uint64_t w[5];
        for (int i = 0; i < 5; i++) w[i] = strtoull(argv[3 + i], NULL, 16);
        perm(w, R);
        for (int i = 0; i < 5; i++) printf("%016llx%c", (unsigned long long)w[i], i == 4 ? '\n' : ' ');
        return 0;
    }
    int R = atoi(argv[2]), logn = atoi(argv[3]);
    uint64_t seed = strtoull(argv[4], NULL, 10);
    int which = 0, pos = 0, wrong = 0, variant = 0, flip_word = 1, flip_bit = 52;
    const char *out;
    if (!strcmp(mode, "plain")) { which = 0; flip_word = atoi(argv[5]); flip_bit = atoi(argv[6]); out = argv[7]; }
    else if (!strcmp(mode, "condA")) { which = 1; pos = atoi(argv[5]); wrong = atoi(argv[6]); out = argv[7]; }
    else if (!strcmp(mode, "condB")) { which = 2; pos = atoi(argv[5]); variant = atoi(argv[6]); wrong = atoi(argv[7]); out = argv[8]; }
    else { fprintf(stderr, "unknown mode\n"); return 2; }

    uint64_t ks = seed * 0x100000001B3ULL + 12345;
    uint64_t k0 = splitmix(&ks), k1 = splitmix(&ks);
    if (which == 2) {                       /* the stage B variant is strong when K1's bit POS equals VARIANT */
        k1 = (k1 & ~(1ULL << pos)) | ((uint64_t)variant << pos);
        if (variant && pos > 0 && (k1 & low_mask(pos)) == 0) k1 |= 1;
    }
    uint64_t iv = (128ULL << 56) | (64ULL << 48) | ((uint64_t)R << 40);
    uint64_t A = iv + k0, B = k0 + k1, Ap = rotl(A, 39), Bp = rotl(B, 11);
    uint64_t pairs = 1ULL << logn, batches = pairs >> 6;
    static uint64_t total[64][64];
    memset(total, 0, sizeof total);
#pragma omp parallel
    {
        uint64_t local[64][64];
        memset(local, 0, sizeof local);
        rng_t rng;
        int tid = 0;
#ifdef _OPENMP
        tid = omp_get_thread_num();
#endif
        seed_rng(&rng, seed * 1000003ULL + (uint64_t)tid * 7919ULL + 1);
#pragma omp for schedule(static)
        for (uint64_t b = 0; b < batches; b++) {
            uint64_t d[64], s[64];
            for (int k = 0; k < 64; k++) {
                uint64_t n0, n1, m0, m1;
                if (which == 0) {
                    n0 = next64(&rng); n1 = next64(&rng);
                    m0 = n0 ^ (flip_word == 0 ? 1ULL << flip_bit : 0); m1 = n1 ^ (flip_word == 1 ? 1ULL << flip_bit : 0);
                } else if (which == 1) {
                    uint64_t x = next64(&rng) & ~low_mask(pos + 1);
                    if (wrong) x |= 1ULL << pos;
                    n0 = rotl(x ^ Ap, 64 - 39); n1 = next64(&rng);
                    m0 = n0; m1 = n1 ^ (1ULL << ((pos - 11 + 64) % 64));
                } else {
                    uint64_t x = next64(&rng) & ~low_mask(pos + 1);
                    if (variant) x |= low_mask(pos);
                    uint64_t y = next64(&rng) & ~(1ULL << pos);
                    int clean = variant;                       /* the Y bit value that keeps E clean */
                    if ((wrong ? 1 - clean : clean)) y |= 1ULL << pos;
                    n0 = rotl(x ^ Ap, 64 - 39); n1 = rotl(y ^ Bp, 64 - 11);
                    m0 = n0 ^ (1ULL << ((pos - 39 + 64) % 64)); m1 = n1;
                }
                d[k] = first_word(R, iv, k0, k1, n0, n1) ^ first_word(R, iv, k0, k1, m0, m1);
            }
            for (int i = 0; i < 64; i++) {             /* s[i]: which of the 64 pairs differ at output bit i */
                uint64_t v = 0;
                for (int k = 0; k < 64; k++) v |= ((d[k] >> i) & 1ULL) << k;
                s[i] = v;
            }
            for (int i = 0; i < 64; i++)
                for (int j = i; j < 64; j++) local[i][j] += (uint64_t)__builtin_popcountll(s[i] & s[j]);
        }
#pragma omp critical
        for (int i = 0; i < 64; i++)
            for (int j = i; j < 64; j++) total[i][j] += local[i][j];
    }
    for (int i = 0; i < 64; i++)
        for (int j = 0; j < i; j++) total[i][j] = total[j][i];
    FILE *f = fopen(out, "wb");
    if (!f) { perror("open"); return 1; }
    fwrite(&pairs, 8, 1, f);
    fwrite(total, 8, 64 * 64, f);
    fclose(f);
    return 0;
}
