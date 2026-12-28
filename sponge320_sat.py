"""
SAT attacks on reduced-round Sponge-320 (sponge320_sat.py). Prints one JSON line per finding.

  python3 sponge320_sat.py keyrec R M SOURCE          recover a Track K key from M records: SOURCE is a challenge folder
                                                      (structured dataset), random:FOLDER (random-nonce dataset) or
                                                      self:SEED / selfrandom:SEED (a test key of our own)
  python3 sponge320_sat.py cico R C3 C4               solve P_R(w0, w1, w2, C3, C4) = (0, ...) for w0, w1, w2
  python3 sponge320_sat.py froute R MAXW              forgery routes: differences only in w0 bits 8-63 before finalization,
                                                      binary search on the weight, up to MAXW
  python3 sponge320_sat.py kroute R MAXW              key-track routes: differences only in the nonce words, observed on
                                                      w0 after R rounds (the last round counts only what reaches w0)
  python3 sponge320_sat.py impossible R               single-bit to single-bit differentials that no route allows
  python3 sponge320_sat.py cico2 R C3 C4              the puzzle with round 1 written by hand (unknowns w0+w1, w1+w2, w2+w3)
  python3 sponge320_sat.py keyrec2 R M SOURCE         key recovery with A = IV + K0 and B = K0 + K1 as the unknowns
  python3 sponge320_sat.py froute_fixed R MAXW BIT    forgery routes starting from one bit of w0
  python3 sponge320_sat.py integral R SET             division-property search for balanced output bits
                                                      SET = P (all bits active but bit 0) or K128 / K64 (nonce bits active)
Needs python-sat, and sponge320_analysis.py beside this file (or in the folder named by SPONGE320_DIR).
"""
import importlib.util, itertools, json, os, sys, time
from pathlib import Path
from pysat.solvers import Solver
from pysat.card import ITotalizer

STEPS = [(k, (k + 1) % 5, (k + 3) % 5) for k in range(5)]
ROT = (39, 11, 7, 44, 58)
RC = [(0x9E3779B97F4A7C15 * (i + 1)) & ((1 << 64) - 1) for i in range(64)]
_HERE = Path(__file__).resolve().parent
HOME = Path(os.environ.get("SPONGE320_DIR", _HERE if (_HERE / "sponge320_analysis.py").exists() else _HERE.parent))


def emit(**fields):
    print(json.dumps(fields), flush=True)


def load_analysis():
    spec = importlib.util.spec_from_file_location("sponge320_analysis", HOME / "sponge320_analysis.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ------------------------------------------------------------ value-level CNF (key recovery, puzzle)

def neg(a):
    return (not a) if isinstance(a, bool) else -a


class ValueCNF:
    """Bits are Python bools (known) or SAT literals; known bits are folded away."""

    def __init__(self):
        self.top, self.clauses = 0, []

    def new(self):
        self.top += 1
        return self.top

    def xor(self, a, b):
        if isinstance(a, bool) and isinstance(b, bool):
            return a != b
        if isinstance(a, bool):
            return neg(b) if a else b
        if isinstance(b, bool):
            return neg(a) if b else a
        if a == b:
            return False
        if a == -b:
            return True
        v = self.new()
        self.clauses += [[-v, a, b], [-v, -a, -b], [v, -a, b], [v, a, -b]]
        return v

    def and_(self, a, b):
        if isinstance(a, bool):
            return b if a else False
        if isinstance(b, bool):
            return a if b else False
        if a == b:
            return a
        if a == -b:
            return False
        v = self.new()
        self.clauses += [[-v, a], [-v, b], [v, -a, -b]]
        return v

    def or_(self, a, b):
        return neg(self.and_(neg(a), neg(b)))

    def maj(self, a, b, c):
        for known, rest in ((a, (b, c)), (b, (a, c)), (c, (a, b))):
            if isinstance(known, bool):
                return self.or_(*rest) if known else self.and_(*rest)
        if a == b or a == c:
            return a
        if b == c:
            return b
        if a == -b:
            return c
        if a == -c:
            return b
        if b == -c:
            return a
        v = self.new()
        self.clauses += [[-v, a, b], [-v, a, c], [-v, b, c], [v, -a, -b], [v, -a, -c], [v, -b, -c]]
        return v

    def add(self, x, y, carry_in=False):
        out, carry = [], carry_in
        for i in range(64):
            out.append(self.xor(self.xor(x[i], y[i]), carry))
            if i < 63:
                carry = self.maj(x[i], y[i], carry)
        return out

    def xor_word(self, a, b):
        return [self.xor(p, q) for p, q in zip(a, b)]

    @staticmethod
    def rotl(bits, r):
        out = [None] * 64
        for i, bit in enumerate(bits):
            out[(i + r) % 64] = bit
        return out

    @staticmethod
    def const(value):
        return [bool((value >> i) & 1) for i in range(64)]

    def word(self):
        return [self.new() for _ in range(64)]

    def sub(self, x, y):
        return self.add(x, [neg(b) for b in y], carry_in=True)

    def permute(self, w, rounds, first=0):
        w = list(w)
        for t in range(first, first + rounds):
            for k, (x, y, z) in enumerate(STEPS):
                w[x] = self.add(w[x], w[y])
                w[z] = self.rotl(self.xor_word(w[z], w[x]), ROT[k])
            w[0] = self.xor_word(w[0], self.const(RC[t]))
        return w

    def require(self, bits, value):
        for i, bit in enumerate(bits):
            want = bool((value >> i) & 1)
            if isinstance(bit, bool):
                if bit != want:
                    self.clauses.append([])
            else:
                self.clauses.append([bit] if want else [-bit])


def word_from_model(true_vars, bits):
    return sum(1 << i for i, b in enumerate(bits) if (b is True) or (not isinstance(b, bool) and b in true_vars))


def solve_values(cnf, label):
    started = time.time()
    with Solver(name="cadical153", bootstrap_with=cnf.clauses) as solver:
        found = solver.solve()
        true_vars = {v for v in solver.get_model() if v > 0} if found else set()
    emit(label=label, solved=found, seconds=round(time.time() - started, 1), variables=cnf.top, clauses=len(cnf.clauses))
    return found, true_vars


def reference_outputs(rounds, records, seed, random_nonces=False):
    """A test instance with a key we choose: outputs computed with the plain permutation."""
    import random
    rng = random.Random(seed)
    key = rng.getrandbits(128).to_bytes(16, "big")
    prefix = rng.getrandbits(112).to_bytes(14, "big")
    k0, k1 = int.from_bytes(key[:8], "big"), int.from_bytes(key[8:], "big")
    iv = (128 << 56) | (64 << 48) | (rounds << 40)
    data, nonces = bytearray(), []
    for j in range(records):
        nonce = rng.getrandbits(128).to_bytes(16, "big") if random_nonces else prefix + j.to_bytes(2, "big")
        nonces.append(nonce)
        w = [iv, k0, k1, int.from_bytes(nonce[:8], "big"), int.from_bytes(nonce[8:], "big")]
        for t in range(rounds):
            for k, (x, y, z) in enumerate(STEPS):
                w[x] = (w[x] + w[y]) & ((1 << 64) - 1)
                v = w[z] ^ w[x]
                w[z] = ((v << ROT[k]) | (v >> (64 - ROT[k]))) & ((1 << 64) - 1)
            w[0] ^= RC[t]
        data += w[0].to_bytes(8, "big") + bytes(16)
    return bytes(data), nonces, key


def keyrec(rounds, records, source):
    """source: self:SEED or selfrandom:SEED (a test key of our own), CHALLENGE_DIR (structured dataset)
    or random:CHALLENGE_DIR (the random-nonce dataset, first ciphertext word XOR plaintext)."""
    iv = (128 << 56) | (64 << 48) | (rounds << 40)
    pairs = []                                                  # (nonce, first output word)
    if source.startswith(("self:", "selfrandom:")):
        seed = int(source.split(":")[1])
        data, nonces, true_key = reference_outputs(rounds, records, seed, source.startswith("selfrandom:"))
        pairs = [(nonces[j], int.from_bytes(data[24 * j:24 * j + 8], "big")) for j in range(records)]
        emit(label="test instance", true_key=true_key.hex())
    else:
        use_random = source.startswith("random:")
        challenge_dir = Path(source.split(":", 1)[1] if use_random else source)
        manifest = json.loads((challenge_dir / "challenge.json").read_text())
        size = 64 if use_random else 24
        entry = next(d for d in manifest["datasets"] if d["track"] == "K" and d["rounds"] == rounds and d["record_bytes"] == size)
        data = (challenge_dir / entry["file"]).read_bytes()
        for j in range(records):
            rec = data[size * j:size * (j + 1)]
            if use_random:
                pairs.append((rec[:16], int.from_bytes(rec[32:40], "big") ^ int.from_bytes(rec[16:24], "big")))
            else:
                prefix = bytes.fromhex(entry["nonce_prefix"])
                pairs.append((prefix + j.to_bytes(2, "big"), int.from_bytes(rec[:8], "big")))
    cnf = ValueCNF()
    k0, k1 = cnf.word(), cnf.word()
    for nonce, out in pairs:
        state = [cnf.const(iv), k0, k1, cnf.const(int.from_bytes(nonce[:8], "big")), cnf.const(int.from_bytes(nonce[8:], "big"))]
        cnf.require(cnf.permute(state, rounds)[0], out)
    found, true_vars = solve_values(cnf, f"key recovery, {rounds} rounds, {records} records, {source.split(':')[0]}")
    if found:
        key = word_from_model(true_vars, k0).to_bytes(8, "big") + word_from_model(true_vars, k1).to_bytes(8, "big")
        emit(label="key found", key=key.hex())


def cico(rounds, c3, c4):
    cnf = ValueCNF()
    free = [cnf.word() for _ in range(3)]
    out = cnf.permute(free + [cnf.const(c3), cnf.const(c4)], rounds)
    cnf.require(out[0], 0)
    found, true_vars = solve_values(cnf, f"puzzle, {rounds} rounds")
    if found:
        emit(label="puzzle solution", words=[f"{word_from_model(true_vars, w):016x}" for w in free])


# ------------------------------------------------------------ difference routes

def anytime_search(A, model, start, end, max_weight, label):
    """Binary search on the weight: every route found and every 'none at most B' proof is printed as it comes,
    so a search cut short by a time limit still leaves its best route and its best lower bound."""
    totalizer = ITotalizer(lits=model.weight_vars, ubound=max_weight + 1, top_id=model.pool.top)
    started = time.time()
    low, high, best = 0, max_weight, None
    with Solver(name="cadical153", bootstrap_with=model.clauses + totalizer.cnf.clauses) as solver:
        while low <= high:
            bound = high if best is None else (low + high) // 2
            if solver.solve(assumptions=[-totalizer.rhs[bound]]):
                true_vars = {v for v in solver.get_model() if v > 0}
                weight = 0
                for words in model.additions:
                    valid, w = A.lm_weight(*(A.word_value(true_vars, word) for word in words))
                    assert valid
                    weight += w
                best, high = weight, weight - 1
                emit(label=label, weight=weight, seconds=round(time.time() - started, 1),
                     start=[f"{A.word_value(true_vars, w):016x}" for w in start],
                     end=[f"{A.word_value(true_vars, w):016x}" for w in end])
            else:
                low = bound + 1
                emit(label=label, proved_none_at_most=bound, seconds=round(time.time() - started, 1))
                if best is None:
                    break
    emit(label=label, finished=True, lightest=best, proved_lowest_possible=low, seconds=round(time.time() - started, 1))
    totalizer.delete()


def froute(rounds, max_weight):
    A = load_analysis()
    model, start, end = A.build_model("differential", rounds)
    for w in range(1, 5):
        model.clauses += [[-b] for b in start[w]]
    model.clauses += [[-start[0][i]] for i in range(8)]       # bits 0-7 of w0 hold the padding byte
    anytime_search(A, model, start, end, max_weight, f"forgery routes, {rounds} rounds")


def kroute(rounds, max_weight):
    A = load_analysis()
    model = A.RouteModel()
    state = [model.word(("start", w)) for w in range(5)]
    start = list(state)
    for w in range(3):                                         # IV and key words carry no difference
        model.clauses += [[-b] for b in state[w]]
    model.clauses.append(state[3] + state[4])
    for t in range(rounds):
        for k in (range(5) if t < rounds - 1 else (0, 2)):     # in the last round only steps 0 and 2 reach w0
            x, y, z = STEPS[k]
            new_x = model.word(("sum", t, k))
            model.differential_add(state[x], state[y], new_x, ("add", t, k))
            mixed = model.xor_word(state[z], new_x, ("xor", t, k))
            state[x], state[z] = new_x, model.rotate_left(mixed, ROT[k])
    anytime_search(A, model, start, [state[0]], max_weight, f"key-track routes, {rounds} rounds")


def impossible(rounds, positions=(0, 21, 42, 63)):
    A = load_analysis()
    model, start, end = A.build_model("differential", rounds)
    singles = [(w, b) for w in range(5) for b in positions]
    started, found = time.time(), 0
    with Solver(name="cadical153", bootstrap_with=model.clauses) as solver:
        for (wi, bi), (wo, bo) in itertools.product(singles, singles):
            assume = [(b if (w == wi and i == bi) else -b) for w in range(5) for i, b in enumerate(start[w])]
            assume += [(b if (w == wo and i == bo) else -b) for w in range(5) for i, b in enumerate(end[w])]
            if not solver.solve(assumptions=assume):
                found += 1
                emit(label=f"impossible, {rounds} rounds", input_word=wi, input_bit=bi, output_word=wo, output_bit=bo)
    emit(label=f"impossible differentials, {rounds} rounds", tested=len(singles) ** 2, impossible=found,
         seconds=round(time.time() - started, 1))


# ------------------------------------------------------------ division property (integrals)

class Division:
    """Conventional bit-based division property: COPY, XOR and AND rules; False marks a bit with division 0."""

    def __init__(self):
        self.top, self.clauses = 0, []

    def new(self):
        self.top += 1
        return self.top

    def copy(self, a):
        if a is False:
            return False, False
        b1, b2 = self.new(), self.new()
        self.clauses += [[-b1, -b2], [-a, b1, b2], [a, -b1], [a, -b2]]
        return b1, b2

    def xor(self, a, b):
        if a is False:
            return b
        if b is False:
            return a
        y = self.new()
        self.clauses += [[-a, -b], [-y, a, b], [y, -a], [y, -b]]
        return y

    def and_(self, a, b):
        if a is False:
            return b
        if b is False:
            return a
        y = self.new()
        self.clauses += [[y, -a], [y, -b], [-y, a, b]]
        return y

    def add(self, x, y):
        z = [None] * 64
        xa, xb = self.copy(x[0]); ya, yb = self.copy(y[0])
        z[0] = self.xor(xa, ya)
        carry = self.and_(xb, yb)
        for i in range(1, 64):
            if i == 63:
                z[i] = self.xor(self.xor(x[i], y[i]), carry)
                break
            xa, xb = self.copy(x[i]); ya, yb = self.copy(y[i])
            t = self.xor(xa, ya)
            ta, tb = self.copy(t)
            ca, cb = self.copy(carry)
            z[i] = self.xor(ta, ca)
            carry = self.xor(self.and_(xb, yb), self.and_(tb, cb))
        return z

    def copy_word(self, bits):
        pairs = [self.copy(b) for b in bits]
        return [p[0] for p in pairs], [p[1] for p in pairs]

    def round(self, w):
        for k, (x, y, z) in enumerate(STEPS):
            w[y], into_add = self.copy_word(w[y])
            w[x] = self.add(w[x], into_add)
            w[x], into_xor = self.copy_word(w[x])
            w[z] = ValueCNF.rotl([self.xor(p, q) for p, q in zip(w[z], into_xor)], ROT[k])
        return w


def integral(rounds, setting):
    model = Division()
    def active_word():
        bits = [model.new() for _ in range(64)]
        model.clauses += [[b] for b in bits]
        return bits
    if setting == "P":
        w = [active_word() for _ in range(5)]
        w[0][0] = False                                    # bit 0 of w0 held constant: 2^319 inputs
        outputs = range(320)
    else:
        w = [[False] * 64 for _ in range(3)] + [active_word(), active_word()]
        if setting == "K64":                               # only N1 varies: 2^64 nonces
            w[3] = [False] * 64
        outputs = range(64)                                # Track K sees w0 only
    for _ in range(rounds):
        w = model.round(w)
    out_bits = [b for word in w for b in word]
    balanced, started = [], time.time()
    with Solver(name="cadical153", bootstrap_with=model.clauses) as solver:
        for j in outputs:
            if out_bits[j] is False:
                balanced.append(j)
                continue
            assume = [out_bits[j]] + [-b for i, b in enumerate(out_bits) if i != j and b is not False]
            if not solver.solve(assumptions=assume):
                balanced.append(j)
    emit(label=f"integral, {setting}, {rounds} rounds", balanced_bits=balanced, tested=len(outputs),
         seconds=round(time.time() - started, 1))


def first_round(cnf, a, b, c_or_k1, w3, w4, k1_given=False):
    """Round 1 of P with a = w0 + w1 and b = w1 + w2 as unknowns. X and Y are then plain XORs.
    For the puzzle c = w2 + X is a third unknown; for key recovery w2 = K1, so c = K1 + X."""
    X = cnf.rotl(cnf.xor_word(w3, a), 39)
    Y = cnf.rotl(cnf.xor_word(w4, b), 11)
    c = cnf.add(c_or_k1, X) if k1_given else c_or_k1
    D = cnf.rotl(cnf.xor_word(a, c), 7)
    E = cnf.add(X, Y)
    F = cnf.rotl(cnf.xor_word(b, E), 44)
    G = cnf.add(Y, D)
    H = cnf.rotl(cnf.xor_word(c, G), 58)
    return [cnf.xor_word(D, cnf.const(RC[0])), F, H, E, G], X


def plain_permute(w, rounds):
    w = list(w)
    for t in range(rounds):
        for k, (x, y, z) in enumerate(STEPS):
            w[x] = (w[x] + w[y]) & ((1 << 64) - 1)
            v = w[z] ^ w[x]
            w[z] = ((v << ROT[k]) | (v >> (64 - ROT[k]))) & ((1 << 64) - 1)
        w[0] ^= RC[t]
    return w


def cico2(rounds, c3, c4, fix_b=None, fix_a=None):
    """fix_b, fix_a: optionally pin b = w1 + w2 and a = w0 + w1 to constants. With a = C3 and b = C4,
    round 1 has X = Y = 0, and c alone (64 bits) must meet the 64-bit condition."""
    cnf = ValueCNF()
    a = cnf.const(fix_a) if fix_a is not None else cnf.word()
    b = cnf.const(fix_b) if fix_b is not None else cnf.word()
    c = cnf.word()
    state, _ = first_round(cnf, a, b, c, cnf.const(c3), cnf.const(c4))
    out = cnf.permute(state, rounds - 1, first=1)
    cnf.require(out[0], 0)
    found, true_vars = solve_values(cnf, f"puzzle with round 1 by hand, {rounds} rounds")
    if found:
        av, bv, cv = (word_from_model(true_vars, w) for w in (a, b, c))
        mask = (1 << 64) - 1
        xv = (((c3 ^ av) << 39) | ((c3 ^ av) >> 25)) & mask
        w2 = (cv - xv) & mask
        w1 = (bv - w2) & mask
        w0 = (av - w1) & mask
        check = plain_permute([w0, w1, w2, c3, c4], rounds)[0]
        emit(label="puzzle solution", rounds=rounds, words=[f"{w0:016x}", f"{w1:016x}", f"{w2:016x}"], first_output_word=f"{check:016x}")


def keyrec2(rounds, records, source):
    """Key recovery with A = IV + K0 and B = K0 + K1 as the unknowns; K1 = B - A + IV."""
    iv = (128 << 56) | (64 << 48) | (rounds << 40)
    pairs = []
    if source.startswith(("self:", "selfrandom:")):
        seed = int(source.split(":")[1])
        data, nonces, true_key = reference_outputs(rounds, records, seed, source.startswith("selfrandom:"))
        pairs = [(nonces[j], int.from_bytes(data[24 * j:24 * j + 8], "big")) for j in range(records)]
        emit(label="test instance", true_key=true_key.hex())
    else:
        use_random = source.startswith("random:")
        challenge_dir = Path(source.split(":", 1)[1] if use_random else source)
        manifest = json.loads((challenge_dir / "challenge.json").read_text())
        size = 64 if use_random else 24
        entry = next(d for d in manifest["datasets"] if d["track"] == "K" and d["rounds"] == rounds and d["record_bytes"] == size)
        data = (challenge_dir / entry["file"]).read_bytes()
        for j in range(records):
            rec = data[size * j:size * (j + 1)]
            if use_random:
                pairs.append((rec[:16], int.from_bytes(rec[32:40], "big") ^ int.from_bytes(rec[16:24], "big")))
            else:
                prefix = bytes.fromhex(entry["nonce_prefix"])
                pairs.append((prefix + j.to_bytes(2, "big"), int.from_bytes(rec[:8], "big")))
    cnf = ValueCNF()
    A, B = cnf.word(), cnf.word()
    K1 = cnf.add(cnf.sub(B, A), cnf.const(iv))
    for nonce, out in pairs:
        n0, n1 = int.from_bytes(nonce[:8], "big"), int.from_bytes(nonce[8:], "big")
        state, _ = first_round(cnf, A, B, K1, cnf.const(n0), cnf.const(n1), k1_given=True)
        cnf.require(cnf.permute(state, rounds - 1, first=1)[0], out)
    found, true_vars = solve_values(cnf, f"key recovery with round 1 by hand, {rounds} rounds, {records} records, {source.split(':')[0]}")
    if found:
        mask = (1 << 64) - 1
        av, bv = word_from_model(true_vars, A), word_from_model(true_vars, B)
        k0 = (av - iv) & mask
        k1 = (bv - k0) & mask
        key = k0.to_bytes(8, "big") + k1.to_bytes(8, "big")
        ok = sum(plain_permute([iv, k0, k1, int.from_bytes(n[:8], "big"), int.from_bytes(n[8:], "big")], rounds)[0] == o for n, o in pairs)
        emit(label="key found", key=key.hex(), records_rebuilt=ok, of=len(pairs))


def froute_fixed(rounds, max_weight, bit):
    """Forgery routes whose input difference is the single bit BIT of w0."""
    A = load_analysis()
    model, start, end = A.build_model("differential", rounds)
    for w in range(5):
        for i, b in enumerate(start[w]):
            model.clauses.append([b] if (w == 0 and i == bit) else [-b])
    anytime_search(A, model, start, end, max_weight, f"forgery routes from w0 bit {bit}, {rounds} rounds")



if __name__ == "__main__":
    command, args = sys.argv[1], sys.argv[2:]
    if command == "keyrec":
        keyrec(int(args[0]), int(args[1]), args[2])
    elif command == "cico":
        cico(int(args[0]), int(args[1], 16), int(args[2], 16))
    elif command == "froute":
        froute(int(args[0]), int(args[1]))
    elif command == "kroute":
        kroute(int(args[0]), int(args[1]))
    elif command == "impossible":
        impossible(int(args[0]))
    elif command == "cico2":
        cico2(int(args[0]), int(args[1], 16), int(args[2], 16), int(args[3], 16) if len(args) > 3 else None,
              int(args[4], 16) if len(args) > 4 else None)
    elif command == "keyrec2":
        keyrec2(int(args[0]), int(args[1]), args[2])
    elif command == "froute_fixed":
        froute_fixed(int(args[0]), int(args[1]), int(args[2]))
    elif command == "integral":
        integral(int(args[0]), args[1])
