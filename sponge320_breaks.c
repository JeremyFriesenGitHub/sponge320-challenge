
/* sponge320_breaks.c: empirical attack tests on Sponge-320's permutation P and its reduced-round modes.
   Modes (all counts written as raw uint32 arrays for the Python side):
     selftest R w0 w1 w2 w3 w4             print P_R(w) in hex
     dlsub SET R LOGN SEED KEYSEED OUT BIT...   the same for chosen input bits (0-319)
     dl SET R LOGN SEED KEYSEED OUT        single-bit input differences, count output difference bits for rounds 1..R
                                           SET = P (random states, all 320 inputs) or K (key-recovery track: state (IV_R, K, N),
                                           inputs = the 128 nonce bits; R is the tier, only round R is meaningful)
     rx R LOGN SEED OUT                    rotational-XOR pairs x' = rotl(x, g) for g = 1..63: count bits of
                                           P_r(x') ^ rotl(P_r(x), g) for r = 1..R, plus exact survivals
     prob SET R LOGN SEED KEYSEED DIN(5) MASK(5) DOUT(5)   count pairs whose masked output difference is DOUT
     top SET R LOGN SEED KEYSEED DIN(5) OUTWORD_A OUTWORD_B   most frequent output differences on one or two words
*/
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _OPENMP
#include <omp.h>
#endif
typedef uint64_t u64;
static u64 RC[64];
static inline u64 rotl(u64 x, int r) { return (x << r) | (x >> ((64 - r) & 63)); }
static inline void rnd(u64 *w, int r) {
    w[0] += w[1]; w[3] = rotl(w[3] ^ w[0], 39);
    w[1] += w[2]; w[4] = rotl(w[4] ^ w[1], 11);
    w[2] += w[3]; w[0] = rotl(w[0] ^ w[2], 7);
    w[3] += w[4]; w[1] = rotl(w[1] ^ w[3], 44);
    w[4] += w[0]; w[2] = rotl(w[2] ^ w[4], 58);
    w[0] ^= RC[r];
}
typedef struct { u64 s[4]; } rng_t;
static inline u64 next(rng_t *g) {
    u64 *s = g->s, result = rotl(s[1] * 5, 7) * 9, t = s[1] << 17;
    s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3]; s[2] ^= t; s[3] = rotl(s[3], 45);
    return result;
}
static void seed_rng(rng_t *g, u64 seed) {
    for (int i = 0; i < 4; i++) {
        seed += 0x9E3779B97F4A7C15ULL; u64 z = seed;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL; z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        g->s[i] = z ^ (z >> 31);
    }
}
static u64 iv_for(int init_rounds) { return (128ULL << 56) | (64ULL << 48) | ((u64)init_rounds << 40); }

#define LEVELS 16
static inline void vadd(u64 *v, u64 d) { for (int l = 0; l < LEVELS && d; l++) { u64 t = v[l] & d; v[l] ^= d; d = t; } }
static void vflush(u64 *v, uint32_t *count) {         /* add the 64 lane counts of v to count[0..63], then clear v */
    for (int j = 0; j < 64; j++) { uint32_t c = 0; for (int l = 0; l < LEVELS; l++) c |= (uint32_t)((v[l] >> j) & 1) << l; count[j] += c; }
    memset(v, 0, LEVELS * sizeof(u64));
}

static void fill_state(char set, rng_t *g, u64 *a, u64 iv, u64 k0, u64 k1) {
    if (set == 'K') { a[0] = iv; a[1] = k0; a[2] = k1; a[3] = next(g); a[4] = next(g); }
    else for (int k = 0; k < 5; k++) a[k] = next(g);
}

int main(int argc, char **argv) {
    for (int i = 0; i < 64; i++) RC[i] = 0x9E3779B97F4A7C15ULL * (u64)(i + 1);
    if (argc < 2) { fprintf(stderr, "mode?\n"); return 1; }
    const char *mode = argv[1];
    if (!strcmp(mode, "selftest")) {
        int R = atoi(argv[2]); u64 w[5];
        for (int k = 0; k < 5; k++) w[k] = strtoull(argv[3 + k], 0, 16);
        for (int r = 0; r < R; r++) rnd(w, r);
        for (int k = 0; k < 5; k++) printf("%016llx%c", (unsigned long long)w[k], k == 4 ? '\n' : ' ');
        return 0;
    }
    if (!strcmp(mode, "dl") || !strcmp(mode, "dlsub")) {
        char set = argv[2][0]; int R = atoi(argv[3]); int logn = atoi(argv[4]);
        u64 seed = strtoull(argv[5], 0, 10), keyseed = strtoull(argv[6], 0, 10); const char *out = argv[7];
        int nin = set == 'K' ? 128 : 320, in0 = set == 'K' ? 192 : 0;
        int chosen[320]; int sub = !strcmp(mode, "dlsub");
        if (sub) { nin = argc - 8; for (int i = 0; i < nin; i++) chosen[i] = atoi(argv[8 + i]); }
        rng_t kg; seed_rng(&kg, keyseed); u64 k0 = next(&kg), k1 = next(&kg), iv = iv_for(R);
        uint32_t *counts = calloc((size_t)R * nin * 320, 4);
        #pragma omp parallel
        {
            int tid = 0;
#ifdef _OPENMP
            tid = omp_get_thread_num();
#endif
            rng_t g; seed_rng(&g, seed * 1000003ULL + (u64)tid * 7919ULL + 1);
            u64 *v = calloc((size_t)R * 5 * LEVELS, 8);
            #pragma omp for schedule(dynamic, 1)
            for (int ii = 0; ii < nin; ii++) {
                int bit = sub ? chosen[ii] : in0 + ii, wi = bit >> 6, bi = bit & 63;
                u64 n = 1ULL << logn, since = 0;
                memset(v, 0, (size_t)R * 5 * LEVELS * 8);
                for (u64 s = 0; s < n; s++) {
                    u64 a[5], b[5];
                    fill_state(set, &g, a, iv, k0, k1);
                    memcpy(b, a, sizeof a); b[wi] ^= 1ULL << bi;
                    for (int r = 0; r < R; r++) { rnd(a, r); rnd(b, r); for (int k = 0; k < 5; k++) vadd(&v[(r * 5 + k) * LEVELS], a[k] ^ b[k]); }
                    if (++since == (1u << LEVELS) - 1) {
                        for (int r = 0; r < R; r++) for (int k = 0; k < 5; k++) vflush(&v[(r * 5 + k) * LEVELS], &counts[((size_t)r * nin + ii) * 320 + k * 64]);
                        since = 0;
                    }
                }
                for (int r = 0; r < R; r++) for (int k = 0; k < 5; k++) vflush(&v[(r * 5 + k) * LEVELS], &counts[((size_t)r * nin + ii) * 320 + k * 64]);
            }
            free(v);
        }
        FILE *f = fopen(out, "wb"); fwrite(counts, 4, (size_t)R * nin * 320, f); fclose(f);
        return 0;
    }
    if (!strcmp(mode, "rx")) {
        int R = atoi(argv[2]); int logn = atoi(argv[3]); u64 seed = strtoull(argv[4], 0, 10); const char *out = argv[5];
        /* per rotation g = 1..63 and round r: 320 bit counts, then one count of exact survivals (difference 0) */
        size_t per = (size_t)R * 321;
        uint32_t *counts = calloc(63 * per, 4);
        #pragma omp parallel
        {
            int tid = 0;
#ifdef _OPENMP
            tid = omp_get_thread_num();
#endif
            rng_t g; seed_rng(&g, seed * 1000003ULL + (u64)tid * 7919ULL + 2);
            u64 *v = calloc((size_t)R * 5 * LEVELS, 8);
            #pragma omp for schedule(dynamic, 1)
            for (int gi = 0; gi < 63; gi++) {
                int gam = gi + 1; u64 n = 1ULL << logn, since = 0;
                memset(v, 0, (size_t)R * 5 * LEVELS * 8);
                uint32_t *mine = &counts[gi * per];
                for (u64 s = 0; s < n; s++) {
                    u64 a[5], b[5];
                    for (int k = 0; k < 5; k++) { a[k] = next(&g); b[k] = rotl(a[k], gam); }
                    for (int r = 0; r < R; r++) {
                        rnd(a, r); rnd(b, r); u64 any = 0;
                        for (int k = 0; k < 5; k++) { u64 d = b[k] ^ rotl(a[k], gam); any |= d; vadd(&v[(r * 5 + k) * LEVELS], d); }
                        if (!any) mine[r * 321 + 320]++;
                    }
                    if (++since == (1u << LEVELS) - 1) {
                        for (int r = 0; r < R; r++) for (int k = 0; k < 5; k++) vflush(&v[(r * 5 + k) * LEVELS], &mine[r * 321 + k * 64]);
                        since = 0;
                    }
                }
                for (int r = 0; r < R; r++) for (int k = 0; k < 5; k++) vflush(&v[(r * 5 + k) * LEVELS], &mine[r * 321 + k * 64]);
            }
            free(v);
        }
        FILE *f = fopen(out, "wb"); fwrite(counts, 4, 63 * per, f); fclose(f);
        return 0;
    }
    if (!strcmp(mode, "prob") || !strcmp(mode, "top")) {
        char set = argv[2][0]; int R = atoi(argv[3]); int logn = atoi(argv[4]);
        u64 seed = strtoull(argv[5], 0, 10), keyseed = strtoull(argv[6], 0, 10);
        u64 din[5]; for (int k = 0; k < 5; k++) din[k] = strtoull(argv[7 + k], 0, 16);
        rng_t kg; seed_rng(&kg, keyseed); u64 k0 = next(&kg), k1 = next(&kg), iv = iv_for(R);
        u64 n = 1ULL << logn;
        if (!strcmp(mode, "prob")) {
            u64 mask[5], dout[5];
            for (int k = 0; k < 5; k++) { mask[k] = strtoull(argv[12 + k], 0, 16); dout[k] = strtoull(argv[17 + k], 0, 16) & mask[k]; }
            unsigned long long hits = 0;
            #pragma omp parallel reduction(+:hits)
            {
                int tid = 0;
#ifdef _OPENMP
                tid = omp_get_thread_num();
#endif
                rng_t g; seed_rng(&g, seed * 1000003ULL + (u64)tid * 7919ULL + 3);
                #pragma omp for schedule(static)
                for (long long s = 0; s < (long long)n; s++) {
                    u64 a[5], b[5]; fill_state(set, &g, a, iv, k0, k1);
                    for (int k = 0; k < 5; k++) b[k] = a[k] ^ din[k];
                    for (int r = 0; r < R; r++) { rnd(a, r); rnd(b, r); }
                    int ok = 1; for (int k = 0; k < 5; k++) if (((a[k] ^ b[k]) & mask[k]) != dout[k]) { ok = 0; break; }
                    hits += ok;
                }
            }
            printf("%llu %llu\n", hits, (unsigned long long)n);
            return 0;
        }
        int wa = atoi(argv[12]), wb = atoi(argv[13]);           /* wb < 0: one word */
        size_t cap = 2 * n; u64 *ka = calloc(cap, 8), *kb = calloc(cap, 8); uint32_t *cnt = calloc(cap, 4);
        rng_t g; seed_rng(&g, seed * 1000003ULL + 4);
        for (u64 s = 0; s < n; s++) {
            u64 a[5], b[5]; fill_state(set, &g, a, iv, k0, k1);
            for (int k = 0; k < 5; k++) b[k] = a[k] ^ din[k];
            for (int r = 0; r < R; r++) { rnd(a, r); rnd(b, r); }
            u64 da = a[wa] ^ b[wa], db = wb >= 0 ? a[wb] ^ b[wb] : 0;
            u64 h = (da * 0x9E3779B97F4A7C15ULL) ^ (db * 0xC2B2AE3D27D4EB4FULL); size_t i = (h ^ (h >> 29)) & (cap - 1);
            while (cnt[i] && (ka[i] != da || kb[i] != db)) i = (i + 1) & (cap - 1);
            ka[i] = da; kb[i] = db; cnt[i]++;
        }
        for (int t = 0; t < 8; t++) {                            /* print the 8 most frequent */
            size_t best = 0; for (size_t i = 0; i < cap; i++) if (cnt[i] > cnt[best]) best = i;
            if (!cnt[best]) break;
            printf("%016llx %016llx %u\n", (unsigned long long)ka[best], (unsigned long long)kb[best], cnt[best]); cnt[best] = 0;
        }
        return 0;
    }
    fprintf(stderr, "unknown mode\n"); return 1;
}
