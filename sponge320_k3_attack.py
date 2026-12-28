"""
Chosen-nonce key recovery on Sponge-320 with 3 initialization rounds (challenge tier K3).

    python3 sponge320_k3_attack.py simulate KEYS [SEED]       run the attack on random test keys of our own
    python3 sponge320_k3_attack.py organizer SEED_FILE CHALLENGE_DIR WORK_DIR
                                                             run it against the K3 tier through the organizer's
                                                             answer command (organizer only: needs the seed file)
    python3 sponge320_k3_attack.py k4search                  why it stops at 3 rounds: the cheapest nonce changes that
                                                             keep rounds 1 and 2 predictable, and the bias that the
                                                             last 2 rounds leave

With an empty header and 8 zero plaintext bytes, the first ciphertext word is w0 after 3 rounds of P on
(IV, K0, K1, N0, N1). Write A = IV + K0 and B = K0 + K1. Round 1 starts with X = rotl(N0 ^ A, 39) and
Y = rotl(N1 ^ B, 11), then adds E = X + Y. Flipping one bit p of Y (nonce bit p - 11 of N1) gives a clean
one-bit difference in E only when no carry moves, and the 3-round output bits are measurably more biased
when it is clean. If the attacker already knows the low p bits of A' = rotl(A, 39), it can zero bits 0..p-1
of X, so the carry into bit p is 0 and the difference is clean exactly when X_p = 0, that is when the
nonce bit it chose equals A'_p. Testing both choices reveals A'_p (stage A, adaptive, bits 0 to 62).

With A known the attacker sets X freely. Flipping bit q of X (nonce bit q - 39 of N0) is clean in E when
Y_q equals the carry into bit q, which the attacker fixes to 0 (low bits of X zero) or to 1 (low bits all
ones); the same choice decides whether c = K1 + X stays clean, so one of the two variants is always strong.
Testing both values of the nonce bit that sets Y_q reveals B'_q = bit q of rotl(B, 11) (stage B).

Bit 63 of A' and of B' never affects a carry, so it is guessed; any bit decided with low confidence is
guessed too, and every guess is checked against outputs already received. No step uses the key: the
attack sees only the oracle's answers.
"""
import json, os, subprocess, sys, tempfile, time
from pathlib import Path
import numpy as np

MASK = (1 << 64) - 1
ROT = (39, 11, 7, 44, 58)
STEPS = [(k, (k + 1) % 5, (k + 3) % 5) for k in range(5)]
RC = [np.uint64((0x9E3779B97F4A7C15 * (i + 1)) & MASK) for i in range(64)]
IV3 = (128 << 56) | (64 << 48) | (3 << 40)          # IV for rounds (3, 32, 32)
SHIFTS = np.arange(64, dtype=np.uint64)


def rotl(x, r):
    r %= 64
    if r == 0:
        return x
    return (x << np.uint64(r)) | (x >> np.uint64(64 - r))


def rotr(x, r):
    return rotl(x, 64 - r % 64)


def rot_int(v, r):
    r %= 64
    return ((v << r) | (v >> (64 - r))) & MASK if r else v


def permute(w, rounds):
    w = [np.array(v, dtype=np.uint64, copy=True) for v in w]
    with np.errstate(over="ignore"):
        for t in range(rounds):
            for k, (x, y, z) in enumerate(STEPS):
                w[x] = w[x] + w[y]
                w[z] = rotl(w[z] ^ w[x], ROT[k])
            w[0] = w[0] ^ RC[t]
    return w


def k3_out(k0, k1, n0, n1):
    """First output word of the K3 variant for nonce words n0, n1 (arrays); k0, k1 may be ints or arrays."""
    shape = n0.shape
    full = lambda v: np.broadcast_to(np.asarray(v, dtype=np.uint64), shape)
    return permute([full(IV3), full(k0), full(k1), n0, n1], 3)[0]


def rand64(n, rng):
    return rng.integers(0, 1 << 63, size=n, dtype=np.uint64) * np.uint64(2) + rng.integers(0, 2, size=n, dtype=np.uint64)


def low_mask(bits):
    return (1 << bits) - 1


def bias_rows(diffs):
    """One row per pair: each output bit's difference minus one half."""
    return ((diffs[:, None] >> SHIFTS[None, :]) & np.uint64(1)).astype(np.float32) - np.float32(0.5)


# ---------------------------------------------------------------- the attacker's measurements

def nonces_stage_a(p, s, a_known, n, rng):
    """N0 makes X's bits 0..p-1 zero (given the known bits of A') and puts guess s at bit p;
    the pair flips N1 bit p - 11, which is bit p of Y."""
    n0p = (rand64(n, rng) & ~np.uint64(low_mask(p + 1))) | np.uint64((a_known & low_mask(p)) | (s << p))
    n0 = rotr(n0p, 39)
    n1 = rand64(n, rng)
    flip = np.uint64(1 << ((p - 11) % 64))
    return (n0, n1), (n0, n1 ^ flip)


def nonces_stage_b(q, s, variant, a_prime, n, rng):
    """X has bits 0..q-1 zero (variant 0) or all ones (variant 1) and X_q = 0; N1 puts guess s at bit q
    of rotl(N1, 11); the pair flips N0 bit q - 39, which is bit q of X."""
    x = (rand64(n, rng) & ~np.uint64(low_mask(q + 1))) | np.uint64(low_mask(q) if variant else 0)
    n0 = rotr(x ^ np.uint64(a_prime), 39)
    n1p = (rand64(n, rng) & ~np.uint64(1 << q)) | np.uint64(s << q)
    n1 = rotr(n1p, 11)
    flip = np.uint64(1 << ((q - 39) % 64))
    return (n0, n1), (n0 ^ flip, n1)


# ---------------------------------------------------------------- offline step: which output bits to read

def _scenario(k0, k1, stage, pos, right, n, rng, variant=0):
    """Average bias row for a test key, when the attacker's guess is right or wrong (used offline only)."""
    a = (IV3 + k0) & MASK
    b = (k0 + k1) & MASK
    a_prime, b_prime = rot_int(a, 39), rot_int(b, 11)
    if stage == "A":
        s = (a_prime >> pos) & 1 if right else 1 - ((a_prime >> pos) & 1)
        first, second = nonces_stage_a(pos, s, a_prime, n, rng)
    else:
        want_y = variant                              # the clean value of Y_q in this variant
        s = ((b_prime >> pos) & 1) ^ (want_y if right else 1 - want_y)
        first, second = nonces_stage_b(pos, s, variant, a_prime, n, rng)
    d = k3_out(k0, k1, *first) ^ k3_out(k0, k1, *second)
    return bias_rows(d).mean(axis=0).astype(np.float64)


def offline_directions(seed=20261224, keys=12, pairs=1 << 14):
    """For every position, the average gap between right and wrong guesses over test keys, keeping only
    the output bits where the gap is clearly above sampling noise."""
    rng = np.random.default_rng(seed)
    noise = np.sqrt(0.5 / (keys * pairs))
    dirs = {"A": np.zeros((64, 64)), "B0": np.zeros((64, 64)), "B1": np.zeros((64, 64))}
    for _ in range(keys):
        k0 = int(rng.integers(0, 1 << 63)) * 2 + int(rng.integers(0, 2))
        k1 = int(rng.integers(0, 1 << 63)) * 2 + int(rng.integers(0, 2))
        for pos in range(63):
            dirs["A"][pos] += (_scenario(k0, k1, "A", pos, True, pairs, rng) - _scenario(k0, k1, "A", pos, False, pairs, rng)) / keys
            for variant, name in ((0, "B0"), (1, "B1")):
                if variant == 1 and pos == 0:
                    continue
                kv = (k1 & ~(1 << pos)) | (variant << pos)     # the key bit that makes this variant strong
                kv |= 1 if variant == 1 and pos > 0 and kv & low_mask(pos) == 0 else 0
                dirs[name][pos] += (_scenario(k0, kv, "B", pos, True, pairs, rng, variant)
                                    - _scenario(k0, kv, "B", pos, False, pairs, rng, variant)) / keys
    for name in dirs:
        dirs[name][np.abs(dirs[name]) < 3 * noise] = 0.0
    return dirs


# ---------------------------------------------------------------- the attack

class Attack:
    def __init__(self, oracle, dirs, rng, z_stop=4.5, first=256, most=1 << 16, log=None):
        self.oracle, self.dirs, self.rng = oracle, dirs, rng
        self.z_stop, self.first, self.most = z_stop, first, most
        self.queries, self.known, self.log = 0, [], log or (lambda **kw: None)

    def ask(self, first, second):
        n = len(first[0])
        out = self.oracle(np.concatenate([first[0], second[0]]), np.concatenate([first[1], second[1]]))
        self.queries += 2 * n
        if len(self.known) < 12:
            self.known.append((int(first[0][0]), int(first[1][0]), int(out[0])))
        return out[:n] ^ out[n:]

    def decide(self, measures):
        """measures: list of (sign, direction, measure(s, n)). Sample both guesses of every measure until
        the summed evidence is clear. Returns the combined z (positive means the bit is 1) and pairs used."""
        values = [([], []) for _ in measures]
        n, used = self.first, 0
        while True:
            zs = []
            for (sign, direction, measure), store in zip(measures, values):
                for s in (0, 1):
                    store[s].append(bias_rows(measure(s, n)) @ direction.astype(np.float32))
                v0, v1 = np.concatenate(store[0]), np.concatenate(store[1])
                spread = np.sqrt(v0.var() / len(v0) + v1.var() / len(v1)) + 1e-12
                zs.append(sign * (v1.mean() - v0.mean()) / spread)
            used += n * len(measures)
            z = float(sum(zs) / np.sqrt(len(zs)))
            if abs(z) >= self.z_stop or used >= self.most:
                return z, used
            n = used // len(measures)

    def run(self, guess_limit=14):
        dA, dB0, dB1 = self.dirs["A"], self.dirs["B0"], self.dirs["B1"]
        a_bits, a_z = 0, []
        for p in range(63):
            measure = lambda s, n, p=p, a=a_bits: self.ask(*nonces_stage_a(p, s, a, n, self.rng))
            z, used = self.decide([(1, dA[p], measure)])
            a_bits |= int(z > 0) << p
            a_z.append(z)
            self.log(stage="A", bit=p, z=round(z, 1), pairs=used, queries=self.queries)
        b_bits, b_z = 0, []
        for q in range(63):
            m0 = lambda s, n, q=q: self.ask(*nonces_stage_b(q, s, 0, a_bits, n, self.rng))
            m1 = lambda s, n, q=q: self.ask(*nonces_stage_b(q, s, 1, a_bits, n, self.rng))
            measures = [(1, dB0[q], m0)] + ([(-1, dB1[q], m1)] if q > 0 else [])
            z, used = self.decide(measures)
            b_bits |= int(z > 0) << q
            b_z.append(z)
            self.log(stage="B", bit=q, z=round(z, 1), pairs=used, queries=self.queries)
        return self.finish(a_bits, a_z, b_bits, b_z, guess_limit)

    def finish(self, a_bits, a_z, b_bits, b_z, guess_limit):
        """Guess bit 63 of A' and B' and the least certain bits, keep the keys that rebuild every output held."""
        doubtful = sorted([("A", i, abs(z)) for i, z in enumerate(a_z)] + [("B", i, abs(z)) for i, z in enumerate(b_z)],
                          key=lambda t: t[2])
        flips = [("A", 63), ("B", 63)] + [(s, i) for s, i, z in doubtful if z < self.z_stop][:max(0, guess_limit - 2)]
        known = self.known
        n0k = np.array([k[0] for k in known], dtype=np.uint64)
        n1k = np.array([k[1] for k in known], dtype=np.uint64)
        outk = np.array([k[2] for k in known], dtype=np.uint64)
        combos = np.arange(1 << len(flips), dtype=np.uint64)
        a_c = np.full(combos.shape, np.uint64(a_bits)); b_c = np.full(combos.shape, np.uint64(b_bits))
        for j, (stage, i) in enumerate(flips):
            bit = ((combos >> np.uint64(j)) & np.uint64(1)) << np.uint64(i)
            if stage == "A":
                a_c = a_c ^ bit
            else:
                b_c = b_c ^ bit
        with np.errstate(over="ignore"):
            k0 = rotr(a_c, 39) - np.uint64(IV3)
            k1 = rotr(b_c, 11) - k0
        ok = np.ones(combos.shape, dtype=bool)
        for i in range(len(known)):
            ok &= k3_out(k0, k1, np.full(combos.shape, n0k[i]), np.full(combos.shape, n1k[i])) == outk[i]
        keys = sorted({(int(k0[i]), int(k1[i])) for i in np.nonzero(ok)[0]})
        return dict(keys=[f"{a:016x}{b:016x}" for a, b in keys], queries=self.queries, guessed_bits=len(flips),
                    weakest_z=round(float(doubtful[0][2]), 1))


# ---------------------------------------------------------------- oracles

def simulated_oracle(key_hex):
    k0, k1 = int(key_hex[:16], 16), int(key_hex[16:], 16)
    return lambda n0, n1: k3_out(k0, k1, n0, n1)


def organizer_oracle(seed_file, challenge_dir, work_dir):
    """Sends each batch as a request file to the organizer's answer command and reads the first
    ciphertext word back. Every nonce is new (checked here), as the oracle requires."""
    script = Path(challenge_dir) / "sponge320_challenge.py"
    work = Path(work_dir); work.mkdir(parents=True, exist_ok=True)
    used = set()
    def oracle(n0, n1):
        nonces = [int(a).to_bytes(8, "big") + int(b).to_bytes(8, "big") for a, b in zip(n0, n1)]
        for nonce in nonces:
            if nonce in used:
                raise RuntimeError("nonce repeated")
            used.add(nonce)
        request, response, served = work / "request.txt", work / "answer.txt", work / "served.jsonl"
        request.write_text("".join(f"{nonce.hex()} - 0000000000000000\n" for nonce in nonces))
        served.unlink(missing_ok=True)          # nonces are checked for repeats above
        subprocess.run([sys.executable, str(script), "answer", str(seed_file), "K", "3", str(request), str(response),
                        str(served)], check=True, capture_output=True, cwd=str(Path(challenge_dir)))
        out = []
        for line, nonce in zip(response.read_text().split("\n"), nonces):
            fields = line.split()
            if fields[0] != nonce.hex() or len(fields) != 3:
                raise RuntimeError("unexpected answer line")
            out.append(int(fields[1][:16], 16))
        return np.array(out, dtype=np.uint64)
    return oracle


def emit(**fields):
    print(json.dumps(fields), flush=True)


# ---------------------------------------------------------------- why the attack stops at 3 rounds

def _hw(v):
    return bin(v).count("1")


def _round1_clean(x, y):
    """Round 1 when the nonce changes X by x and Y by y and no carry moves: carry conditions, difference."""
    nomsb = (1 << 63) - 1
    cost = _hw(x & nomsb) + _hw((x | y) & nomsb) + _hw((y | rot_int(x, 7)) & nomsb)
    e, g = x ^ y, y ^ rot_int(x, 7)
    return cost, [rot_int(x, 7), rot_int(e, 44), rot_int(x ^ g, 58), e, g]


def _round_xor(d):
    """One round on differences, each addition passing its inputs' XOR (the cheapest choice): cost, difference."""
    nomsb, d, cost = (1 << 63) - 1, list(d), 0
    for k, (a, b, z) in enumerate(STEPS):
        cost += _hw((d[a] | d[b]) & nomsb)
        d[a] ^= d[b]
        d[z] = rot_int(d[z] ^ d[a], ROT[k])
    return cost, d


def _last_two_rounds_bias(diff, first, n, rng):
    """Best single-bit bias of w0 after rounds first and first + 1, from random states differing by diff."""
    s = [rand64(n, rng) for _ in range(5)]
    t = [s[i] ^ np.uint64(diff[i]) for i in range(5)]
    def run(w):
        w = [v.copy() for v in w]
        with np.errstate(over="ignore"):
            for r in (first, first + 1):
                for k, (x, y, z) in enumerate(STEPS):
                    w[x] = w[x] + w[y]
                    w[z] = rotl(w[z] ^ w[x], ROT[k])
                w[0] = w[0] ^ RC[r]
        return w[0]
    f = bias_rows(run(s) ^ run(t)).mean(axis=0)
    j = int(np.argmax(np.abs(f)))
    return j, float(f[j])


def k4_search(keep=120, pairs=1 << 20, seed=7):
    """Every nonce change with at most 2 bits in X and Y (one of them at most 1): the cheapest way to keep
    rounds 1 and 2 predictable, and the bias the last 2 rounds then leave. Estimates the 4-round signal."""
    rng = np.random.default_rng(seed)
    singles = [0] + [1 << i for i in range(64)]
    doubles = [(1 << i) | (1 << j) for i in range(64) for j in range(i + 1, 64)]
    import itertools
    found = []
    for x, y in itertools.chain(itertools.product(singles, singles + doubles), itertools.product(doubles, singles)):
        if x or y:
            c1, d = _round1_clean(x, y)
            c2, d2 = _round_xor(d)
            found.append((c1 + c2, sum(_hw(v) for v in d2), c1, c2, x, y, d2))
    found.sort(key=lambda r: (r[0], r[1]))
    check = _last_two_rounds_bias([0, 1 << 43, 1 << 57, 1 << 63, 1 << 63], 1, pairs, rng)
    emit(step="checked", nonce_changes=len(found), k3_start_last_two_rounds=dict(bit=check[0], bias=round(check[1], 3)))
    best = []
    for total, active, c1, c2, x, y, d2 in found[:keep]:
        j, b = _last_two_rounds_bias(d2, 2, pairs, rng)
        best.append((2.0 ** -c2 * abs(b), c1, c2, active, x, y, j, b))
    best.sort(reverse=True)
    for est, c1, c2, active, x, y, j, b in best[:5]:
        emit(x=f"{x:016x}", y=f"{y:016x}", round1_conditions=c1, round2_conditions=c2, bits_changed_after_round2=active,
             last_two_rounds_bias=round(b, 3), estimate_log2=round(float(np.log2(est)), 1))
    return best


if __name__ == "__main__":
    mode, args = sys.argv[1], sys.argv[2:]
    started = time.time()
    if mode == "k4search":
        k4_search()
        emit(summary="4-round search done", seconds=round(time.time() - started, 1))
        sys.exit(0)
    dirs = offline_directions()
    emit(step="offline directions", seconds=round(time.time() - started, 1))
    if mode == "simulate":
        rng = np.random.default_rng(int(args[1]) if len(args) > 1 else 1)
        wins = 0
        for t in range(int(args[0])):
            key = f"{int(rng.integers(0, 1 << 62)) * 4 + int(rng.integers(0, 4)):016x}{int(rng.integers(0, 1 << 62)) * 4 + int(rng.integers(0, 4)):016x}"
            result = Attack(simulated_oracle(key), dirs, rng).run()
            wins += result["keys"] == [key]
            emit(test_key=t, found=result["keys"] == [key], candidates=len(result["keys"]), queries=result["queries"],
                 guessed_bits=result["guessed_bits"], weakest_z=result["weakest_z"])
        emit(summary="simulated keys recovered", recovered=wins, of=int(args[0]), seconds=round(time.time() - started, 1))
    elif mode == "organizer":
        seed_file, challenge_dir, work_dir = args
        rng = np.random.default_rng(int.from_bytes(os.urandom(8), "big"))
        progress = lambda **kw: emit(**kw) if kw["bit"] % 8 == 7 or kw["bit"] == 62 else None
        result = Attack(organizer_oracle(seed_file, challenge_dir, work_dir), dirs, rng, log=progress).run()
        Path(work_dir, "recovered_keys.txt").write_text("\n".join(result["keys"]) + "\n")
        os.chmod(Path(work_dir, "recovered_keys.txt"), 0o600)
        emit(summary="K3 attack finished", candidates=len(result["keys"]), queries=result["queries"],
             guessed_bits=result["guessed_bits"], weakest_z=result["weakest_z"],
             keys_saved_to="recovered_keys.txt (not printed)", seconds=round(time.time() - started, 1))
