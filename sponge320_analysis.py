"""
Attack bounds and bit mixing for Sponge-320's permutation P.

The route searches build a SAT model of every differential or linear route (trail)
through r rounds of P, and ask the CaDiCaL solver for the lightest one. A route of
weight w holds for 1 in 2^w input pairs (differential) or has correlation 2^-w (linear).
When the solver answers that no route of weight <= B exists, that is a proof for the
model. The script checks the model against the real P by measuring the routes it finds.

    python3 sponge320_analysis.py           lightest routes over 1-3 rounds (differential)
                                            and 1-2 rounds (linear), measured on the real P;
                                            the round count the bounds give; bit mixing.
                                            About a minute.
    python3 sponge320_analysis.py --full    also re-proves the 4-round differential bound
                                            (>= 22) and the 3-round linear bound (>= 10).
                                            About half an hour.

Needs numpy and python-sat:  pip install numpy python-sat
"""

import argparse
import itertools
import json
import time

import numpy as np
from pysat.card import ITotalizer
from pysat.formula import IDPool
from pysat.solvers import Solver

WORD_BITS = 64
NUM_WORDS = 5
STATE_BITS = NUM_WORDS * WORD_BITS
WORD_MASK = (1 << WORD_BITS) - 1
STEPS = [(k, (k + 1) % NUM_WORDS, (k + 3) % NUM_WORDS) for k in range(NUM_WORDS)]
ROTATIONS = (39, 11, 7, 44, 58)
ROUND_CONSTANTS = [(0x9E3779B97F4A7C15 * (i + 1)) & WORD_MASK for i in range(64)]

# A differential of weight w needs about 2^w input pairs, and a linear approximation of
# weight w about 2^(2w) inputs. Both reach the 128-bit key's 2^128 at these weights.
TARGETS = {"differential": 128, "linear": 64}

# Bounds that only --full re-proves; the quick run uses these recorded values.
RECORDED_BOUNDS = {"differential": {4: 22}, "linear": {3: 10}}


# ---------------------------------------------------------------- SAT model of routes

class RouteModel:
    """CNF clauses for one route search. Each weight variable is 1 where the route pays one bit."""

    def __init__(self, word_bits=WORD_BITS):
        self.n = word_bits
        self.pool = IDPool()
        self.clauses = []
        self.weight_vars = []
        self.additions = []

    def word(self, tag):
        return [self.pool.id((tag, i)) for i in range(self.n)]

    def xor2(self, out, a, b):
        self.clauses += [[-out, a, b], [-out, -a, -b], [out, -a, b], [out, a, -b]]

    def xor3(self, out, a, b, c):
        for va, vb, vc in itertools.product((0, 1), repeat=3):
            value = va ^ vb ^ vc
            self.clauses.append([-a if va else a, -b if vb else b, -c if vc else c, out if value else -out])

    def xor_word(self, a, b, tag):
        out = self.word(tag)
        for o, x, y in zip(out, a, b):
            self.xor2(o, x, y)
        return out

    def rotate_left(self, bits, amount):
        rotated = [None] * self.n
        for i, bit in enumerate(bits):
            rotated[(i + amount) % self.n] = bit
        return rotated

    def differential_add(self, x, y, z, tag):
        """Differences x and y into a modular addition can give difference z (Lipmaa-Moriai)."""
        def forbid(assignment):
            return [-var if value else var for var, value in assignment]
        for a, b, c in itertools.product((0, 1), repeat=3):
            if a ^ b ^ c:
                self.clauses.append(forbid([(x[0], a), (y[0], b), (z[0], c)]))
        for j in range(1, self.n):
            for a, b, c in itertools.product((0, 1), repeat=3):
                blocked = forbid([(x[j], a), (y[j], b), (z[j], c)])
                if a ^ b ^ c:
                    self.clauses.append([x[j - 1], y[j - 1], z[j - 1]] + blocked)
                else:
                    self.clauses.append([-x[j - 1], -y[j - 1], -z[j - 1]] + blocked)
        for i in range(self.n - 1):                 # the top bit costs nothing
            u = self.pool.id((tag, "weight", i))
            self.weight_vars.append(u)
            self.clauses += [[-x[i], y[i], u], [x[i], -y[i], u], [-x[i], z[i], u], [x[i], -z[i], u]]
        self.additions.append((x, y, z))

    def linear_add(self, u, v, w, tag):
        """Output mask u and input masks v, w of a modular addition (Wallen); weight = HW(carry mask)."""
        n = self.n
        parity = [self.pool.id((tag, "parity", i)) for i in range(n)]
        for i in range(n):
            self.xor3(parity[i], u[i], v[i], w[i])
        carry = [self.pool.id((tag, "carry", i)) for i in range(n - 1)]
        self.clauses += [[-carry[n - 2], parity[n - 1]], [carry[n - 2], -parity[n - 1]]]
        for i in range(n - 3, -1, -1):
            self.xor2(carry[i], carry[i + 1], parity[i + 1])
        for i in range(n):
            for other in (v, w):
                if i == n - 1:
                    self.clauses += [[-u[i], other[i]], [u[i], -other[i]]]
                else:
                    self.clauses += [[-u[i], other[i], carry[i]], [u[i], -other[i], carry[i]]]
        self.weight_vars.extend(carry)
        self.additions.append((u, v, w))

    def at_least(self, lits, k, tag):
        """At least k of lits are true (sequential counter, about len(lits) * k variables)."""
        def count(i, j):                            # at least j of the first i literals are true
            return self.pool.id((tag, "count", i, j))
        for i in range(1, len(lits) + 1):
            for j in range(1, min(i, k) + 1):
                without_this = [count(i - 1, j)] if j <= i - 1 else []
                self.clauses.append([-count(i, j), lits[i - 1]] + without_this)
                if j > 1:
                    self.clauses.append([-count(i, j), count(i - 1, j - 1)] + without_this)
        self.clauses.append([count(len(lits), k)])


def build_model(kind, num_rounds, rotations=ROTATIONS):
    """The model, plus the variables of the route's start and end (five words each)."""
    model = RouteModel()
    state = [model.word(("start", w)) for w in range(NUM_WORDS)]
    start = list(state)
    model.clauses.append([bit for word in state for bit in word])      # not the empty route
    for t in range(num_rounds):
        for k, (x, y, z) in enumerate(STEPS):
            if kind == "differential":
                new_x = model.word(("sum", t, k))
                model.differential_add(state[x], state[y], new_x, ("add", t, k))
                mixed = model.xor_word(state[z], new_x, ("xor", t, k))
                state[x], state[z] = new_x, model.rotate_left(mixed, rotations[k])
            else:
                into_add = model.word(("y into add", t, k))
                new_y = model.xor_word(state[y], into_add, ("y kept", t, k))
                sum_mask = model.word(("sum", t, k))
                model.linear_add(sum_mask, state[x], into_add, ("add", t, k))
                new_x = model.xor_word(sum_mask, state[z], ("x kept", t, k))
                state[x], state[y], state[z] = new_x, new_y, model.rotate_left(state[z], rotations[k])
        # a round constant changes no XOR difference, and only the sign of a correlation
    return model, start, state


def word_value(true_vars, bits):
    return sum(1 << i for i, bit in enumerate(bits) if bit in true_vars)


def lm_weight(alpha, beta, gamma, n=WORD_BITS):
    """Whether differences alpha + beta -> gamma can happen, and the weight (Lipmaa-Moriai)."""
    mask = (1 << n) - 1
    def all_equal(p, q, r):
        return (~p ^ q) & (~p ^ r) & mask
    valid = (all_equal(alpha << 1, beta << 1, gamma << 1) & (alpha ^ beta ^ gamma ^ (beta << 1)) & mask) == 0
    return valid, bin(~all_equal(alpha, beta, gamma) & (mask >> 1)).count("1")


def wallen_weight(u, v, w, n=WORD_BITS):
    """Whether masks (u out; v, w in) correlate through an addition, and the weight (Wallen)."""
    mask = (1 << n) - 1
    parity, carry_mask, carry = u ^ v ^ w, 0, 0
    for i in range(n - 2, -1, -1):
        carry ^= (parity >> (i + 1)) & 1
        carry_mask |= carry << i
    valid = ((u ^ v) & ~carry_mask & mask) == 0 and ((u ^ w) & ~carry_mask & mask) == 0
    return valid, bin(carry_mask).count("1")


def split_floor(proven, num_rounds):
    """Lowest weight a num_rounds route can have, from proven bounds on its consecutive pieces."""
    longest = max(proven, default=1)
    floor = [0] * (num_rounds + 1)
    for total in range(1, num_rounds + 1):
        floor[total] = max(proven.get(piece, 0) + floor[total - piece]
                           for piece in range(1, min(longest, total) + 1))
    return floor[num_rounds]


def rounds_needed(proven, target):
    """First round count from which no single route can be lighter than target."""
    if not any(proven.values()):
        raise ValueError("no positive bound to build on")
    total = 1
    while split_floor(proven, total) < target:
        total += 1
    return total


def lightest_route(kind, num_rounds, rotations=ROTATIONS, proven=None, give_up_above=64, log=print):
    """Search upward for the lightest route over num_rounds rounds.

    proven maps a shorter round count to the lowest weight proven for it: any that many
    consecutive rounds of this route weigh at least that much, which prunes the search
    and sets the first bound tried. Returns (weight, route) for the lightest route, or
    (None, bound) when every weight below bound was ruled out.
    """
    shorter = {r: w for r, w in (proven or {}).items() if r < num_rounds and w > 0}
    model, start, end = build_model(kind, num_rounds, rotations)
    per_round = len(model.weight_vars) // num_rounds
    for length, weight in shorter.items():
        for first in range(num_rounds - length + 1):
            window = model.weight_vars[first * per_round:(first + length) * per_round]
            model.at_least(window, weight, ("window", length, first))
    bound = split_floor(shorter, num_rounds) if shorter else 0
    totalizer = ITotalizer(lits=model.weight_vars, ubound=give_up_above + 1, top_id=model.pool.top)
    try:
        with Solver(name="cadical153", bootstrap_with=model.clauses + totalizer.cnf.clauses) as solver:
            while bound <= give_up_above:
                started = time.time()
                found = solver.solve(assumptions=[-totalizer.rhs[bound]])
                log(f"{kind}, {num_rounds} rounds, weight <= {bound}: "
                    f"{'route found' if found else 'none exists'} ({time.time() - started:.1f} s)")
                if found:
                    true_vars = {v for v in solver.get_model() if v > 0}
                    break
                bound += 1
            else:
                return None, bound
    finally:
        totalizer.delete()
    weigh = lm_weight if kind == "differential" else wallen_weight
    total = 0
    for words in model.additions:
        valid, weight = weigh(*(word_value(true_vars, word) for word in words))
        assert valid, "the model allowed a step that cannot happen"
        total += weight
    assert total == bound, (total, bound)
    route = dict(start=[word_value(true_vars, w) for w in start], end=[word_value(true_vars, w) for w in end])
    return bound, route


# ---------------------------------------------------------------- the real P, vectorised

def rotate_left_np(x, amount):
    return (x << np.uint64(amount)) | (x >> np.uint64(WORD_BITS - amount))


def one_round_np(words, round_index, rotations=ROTATIONS):
    for (x, y, z), rotation in zip(STEPS, rotations):
        words[x] = words[x] + words[y]
        words[z] = rotate_left_np(words[z] ^ words[x], rotation)
    words[0] = words[0] ^ np.uint64(ROUND_CONSTANTS[round_index])


def rounds_np(words, num_rounds, rotations=ROTATIONS):
    state = [w.copy() for w in words]
    for i in range(num_rounds):
        one_round_np(state, i, rotations)
    return state


def parity_np(x):
    for shift in (32, 16, 8, 4, 2, 1):
        x = x ^ (x >> np.uint64(shift))
    return (x & np.uint64(1)).astype(np.int8)


def measure_route(kind, num_rounds, route, rotations=ROTATIONS, samples=1 << 21, seed=64):
    """How often a differential route's output difference appears over random inputs,
    or a linear route's measured correlation."""
    rng = np.random.default_rng(seed)
    words = [rng.bit_generator.random_raw(samples).astype(np.uint64) for _ in range(NUM_WORDS)]
    if kind == "differential":
        first = rounds_np(words, num_rounds, rotations)
        second = rounds_np([w ^ np.uint64(d) for w, d in zip(words, route["start"])], num_rounds, rotations)
        hits = np.ones(samples, dtype=bool)
        for w in range(NUM_WORDS):
            hits &= (first[w] ^ second[w]) == np.uint64(route["end"][w])
        return float(hits.mean())
    out = rounds_np(words, num_rounds, rotations)
    parity = np.zeros(samples, dtype=np.int8)
    for w in range(NUM_WORDS):
        parity ^= parity_np(words[w] & np.uint64(route["start"][w])) ^ parity_np(out[w] & np.uint64(route["end"][w]))
    return float(1 - 2 * parity.mean())


def mixing(rotations=ROTATIONS, max_rounds=6, samples=4000, seed=320, chunk=32):
    """rates[r, i, j]: how often flipping input bit i flips output bit j after r + 1 rounds."""
    rng = np.random.default_rng(seed)
    rates = np.zeros((max_rounds, STATE_BITS, STATE_BITS))
    for first_bit in range(0, STATE_BITS, chunk):
        a = [rng.bit_generator.random_raw(chunk * samples).astype(np.uint64) for _ in range(NUM_WORDS)]
        b = [w.copy() for w in a]
        for j in range(chunk):
            bit = first_bit + j
            b[bit // WORD_BITS][j * samples:(j + 1) * samples] ^= np.uint64(1) << np.uint64(bit % WORD_BITS)
        for r in range(max_rounds):
            one_round_np(a, r, rotations)
            one_round_np(b, r, rotations)
            for word in range(NUM_WORDS):
                difference = (a[word] ^ b[word]).reshape(chunk, samples)
                bits = np.unpackbits(difference.view(np.uint8).reshape(chunk, samples, 8), axis=2, bitorder="little")
                rates[r, first_bit:first_bit + chunk, word * WORD_BITS:(word + 1) * WORD_BITS] = \
                    bits.sum(axis=1) / samples
    return rates


def mixing_summary(rates, samples):
    """Per round: share of (input bit, output bit) pairs reached at all, and fully mixed
    (flip rate within 5.5 standard errors of 1/2); worst bias; mean output bits flipped."""
    allowed = 5.5 * 0.5 / np.sqrt(samples)
    rows = []
    for r in range(rates.shape[0]):
        bias = np.abs(rates[r] - 0.5)
        rows.append(dict(rounds=r + 1, pairs_reached=float((rates[r] > 0).mean()),
                         pairs_mixed=float((bias <= allowed).mean()), worst_bias=float(bias.max()),
                         mean_bits_flipped=float(rates[r].sum(axis=1).mean())))
    return rows


# ---------------------------------------------------------------- report

def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--full", action="store_true",
                        help="also re-prove the 4-round differential and 3-round linear bounds")
    parser.add_argument("--rotations", default=",".join(map(str, ROTATIONS)),
                        help="five rotation amounts to analyse, comma-separated (default: Sponge-320's)")
    parser.add_argument("--save", help="also write the results to this JSON file")
    args = parser.parse_args()
    rotations = tuple(int(r) for r in args.rotations.split(","))
    if len(rotations) != NUM_WORDS or not all(0 < r < WORD_BITS for r in rotations):
        parser.error("give five rotation amounts between 1 and 63")
    results = dict(rotations=rotations, routes=[], bounds={}, rounds_needed={}, mixing=[])

    print(f"Rotations {rotations}\n\nLightest routes")
    proven = {"differential": {}, "linear": {}}
    for kind, round_counts in (("differential", (1, 2, 3)), ("linear", (1, 2))):
        for num_rounds in round_counts:
            weight, route = lightest_route(kind, num_rounds, rotations, proven[kind], log=lambda line: print("  " + line))
            proven[kind][num_rounds] = weight
            entry = dict(kind=kind, rounds=num_rounds, lightest_weight=weight)
            if num_rounds > 1:                     # one round has weight 0: nothing to measure
                measured = abs(measure_route(kind, num_rounds, route, rotations))
                print(f"    measured on the real P over 2^21 inputs: {measured:.5f}, "
                      f"model predicts {2.0 ** -weight:.5f}")
                entry["measured"] = measured
            results["routes"].append(entry)

    for kind, num_rounds, last_bound in (("differential", 4, 21), ("linear", 3, 9)):
        if args.full:
            weight, lower = lightest_route(kind, num_rounds, rotations, proven[kind], give_up_above=last_bound,
                                           log=lambda line: print("  " + line, flush=True))
            proven[kind][num_rounds] = weight if weight is not None else lower
            how = "exact" if weight is not None else "lower bound proven in this run"
        elif rotations == ROTATIONS:
            proven[kind][num_rounds] = RECORDED_BOUNDS[kind][num_rounds]
            how = "lower bound recorded from a --full run"
        else:
            continue
        print(f"  {kind}, {num_rounds} rounds: weight >= {proven[kind][num_rounds]} ({how})")
    results["bounds"] = proven

    print("\nRound count")
    for kind in ("differential", "linear"):
        needed = rounds_needed(proven[kind], TARGETS[kind])
        results["rounds_needed"][kind] = needed
        print(f"  {kind}: from round {needed}, no single route can be lighter than weight {TARGETS[kind]}")

    samples = 4000
    print(f"\nBit mixing ({samples} random inputs per input bit)")
    print("  rounds  pairs reached  pairs fully mixed  worst bias  mean bits flipped")
    for row in mixing_summary(mixing(rotations, samples=samples), samples):
        print(f"  {row['rounds']:>6}  {row['pairs_reached']:>12.2%}  {row['pairs_mixed']:>17.2%}  "
              f"{row['worst_bias']:>10.3f}  {row['mean_bits_flipped']:>17.1f}")
        results["mixing"].append(row)

    if args.save:
        with open(args.save, "w") as handle:
            json.dump(results, handle, indent=2)


if __name__ == "__main__":
    main()
