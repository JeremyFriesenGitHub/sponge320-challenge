"""
Attacks on Sponge-320 that go beyond single routes: routes that cluster into one
differential or linear hull, boomerangs, differential-linear attacks, rotational pairs,
cube tests (algebraic degree) and how fast the inverse permutation mixes.
Learning project: no cryptographer has reviewed Sponge-320; do not protect real data with it.

    python3 sponge320_attacks.py bounds       how many rounds boomerang, differential-linear and
                                              rotational attacks could reach, from the proven
                                              route table (instant)
    python3 sponge320_attacks.py clustering   light 3- and 4-round differential and 3-round linear
                                              routes, then the real probability and correlation
                                              summed over every route between the same endpoints
                                              (about 20 minutes)
    python3 sponge320_attacks.py cubes        cube tests on the reduced-round initialization (minutes)
    python3 sponge320_attacks.py rotational   rotational pairs, with and without round constants
    python3 sponge320_attacks.py inverse      bit mixing of the inverse permutation

Needs sponge320_analysis.py and sponge320_attacks.c beside it, gcc, numpy and python-sat.
"""

import argparse
import importlib.util
import json
import math
import subprocess
import tempfile
import time
from pathlib import Path

import numpy as np
from pysat.card import ITotalizer
from pysat.solvers import Solver

HERE = Path(__file__).resolve().parent


def load_beside(name):
    """Load a module that sits beside this file, without putting its folder on the import path."""
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


analysis = load_beside("sponge320_analysis")

# Lowest route weights proven for Sponge-320's rotations (sponge320_analysis.py --full re-proves them)
DIFFERENTIAL_BOUNDS = {1: 0, 2: 2, 3: 9, 4: 22}
LINEAR_BOUNDS = {1: 0, 2: 2, 3: 10}
TARGET = 128                 # log2 of the most work or data an attack may use: the key size
FREE_MIDDLE_ROUNDS = 2       # rounds a boomerang or differential-linear attack may cross for free in the middle
ROTATIONAL_BITS_PER_ADDITION = -math.log2(0.375)   # a rotate-by-one pair survives an addition 3/8 of the time


# ---------------------------------------------------------------- limits from the proven route table

def floors(bounds, max_rounds):
    """floors[r]: lowest weight an r-round route can have, by splitting it into proven pieces."""
    return [analysis.split_floor(bounds, r) for r in range(max_rounds + 1)]


def boomerang_reach(differential_bounds=DIFFERENTIAL_BOUNDS, free_rounds=FREE_MIDDLE_ROUNDS, target=TARGET,
                    max_rounds=64):
    """Most rounds a boomerang could cover. Differentials of probability p over r0 rounds and q over
    r1 rounds give a boomerang of probability about p^2 q^2, which must stay above 2^-target."""
    floor = floors(differential_bounds, max_rounds)
    covered = max(r0 + r1 for r0 in range(max_rounds + 1) for r1 in range(max_rounds + 1 - r0)
                  if 2 * (floor[r0] + floor[r1]) < target)
    return covered + free_rounds


def differential_linear_reach(differential_bounds=DIFFERENTIAL_BOUNDS, linear_bounds=LINEAR_BOUNDS,
                              free_rounds=FREE_MIDDLE_ROUNDS, target=TARGET, max_rounds=64):
    """Most rounds a differential-linear attack could cover. A differential of probability p over
    r0 rounds, then a linear approximation of correlation c over r1 rounds, needs about
    p^-2 c^-4 inputs, which must stay below 2^target."""
    floor_d, floor_l = floors(differential_bounds, max_rounds), floors(linear_bounds, max_rounds)
    covered = max(r0 + r1 for r0 in range(max_rounds + 1) for r1 in range(max_rounds + 1 - r0)
                  if 2 * floor_d[r0] + 4 * floor_l[r1] < target)
    return covered + free_rounds


def rotational_reach(bits_per_round, target=TARGET):
    """Most rounds a rotational pair could survive with probability above 2^-target, at a measured
    cost per round, before counting the round constants (which break plain rotational pairs)."""
    return math.ceil(target / bits_per_round) - 1


def rotational_cost_per_round(rows):
    """Cheapest cost per round seen in the measurements without constants: the average over the
    longest measured run, or the step between its last two rounds, whichever is smaller."""
    measured = [row for row in rows if row["without_constants"] > 0]
    bits = {row["rounds"]: -math.log2(row["without_constants"]) for row in measured}
    longest = max(bits)
    candidates = [bits[longest] / longest]
    if longest - 1 in bits:
        candidates.append(bits[longest] - bits[longest - 1])
    return min(candidates)


def rounds_needed_with_gain(bounds, gains, target=TARGET):
    """Round count from which no differential reaches 2^-target, if every proven piece of r rounds
    is weakened by gains[r] bits because many routes add up."""
    weakened = {r: max(0.0, w - gains.get(r, 0.0)) for r, w in bounds.items()}
    total = 1
    while analysis.split_floor(weakened, total) < target:
        total += 1
    return total


# ---------------------------------------------------------------- routes and their real probability

def lightest_from(kind, num_rounds, start, shorter, give_up_above, log=print):
    """Upward search for the lightest route, from a weight below which an earlier search already
    ruled out every route. Returns (weight, route), or (None, bound) if give_up_above was passed."""
    model, start_vars, end_vars = analysis.build_model(kind, num_rounds)
    per_round = len(model.weight_vars) // num_rounds
    shorter = {r: w for r, w in shorter.items() if r < num_rounds and w > 0}
    for length, weight in shorter.items():
        for first in range(num_rounds - length + 1):
            window = model.weight_vars[first * per_round:(first + length) * per_round]
            model.at_least(window, weight, ("window", length, first))
    bound = max(start, analysis.split_floor(shorter, num_rounds))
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
    weigh = analysis.lm_weight if kind == "differential" else analysis.wallen_weight
    total = 0
    for words in model.additions:
        valid, weight = weigh(*(analysis.word_value(true_vars, word) for word in words))
        assert valid, "the model allowed a step that cannot happen"
        total += weight
    assert total == bound, f"found weight {total} below the starting bound {bound}: the earlier proof is wrong"
    route = dict(start=[analysis.word_value(true_vars, w) for w in start_vars],
                 end=[analysis.word_value(true_vars, w) for w in end_vars])
    return total, route


def build_helper(folder):
    binary = Path(folder) / "sponge320_attacks"
    subprocess.run(["gcc", "-O3", "-march=native", "-o", str(binary), str(HERE / "sponge320_attacks.c")], check=True)
    return binary


def run_helper(binary, *arguments):
    result = subprocess.run([str(binary), *map(str, arguments)], capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


def hex_words(words):
    return [f"{w:016x}" for w in words]


def measure_differential(binary, num_rounds, route, log2_pairs=30, seed=1):
    """Real probability of the route's differential (same start and end, any route between)."""
    out = run_helper(binary, "differential", num_rounds, *hex_words(route["start"]), *hex_words(route["end"]),
                     log2_pairs, seed)
    return out["hits"] / out["pairs"], out["hits"]


def measure_linear(binary, num_rounds, route, log2_samples=30, seed=2):
    """Real correlation of the route's input and output masks (any route between)."""
    out = run_helper(binary, "linear", num_rounds, *hex_words(route["start"]), *hex_words(route["end"]),
                     log2_samples, seed)
    return out["sum"] / out["samples"]


def most_likely_outputs(num_rounds, input_difference, samples=1 << 21, seed=5, top=5):
    """The output differences seen most often for one input difference, with their frequency."""
    rng = np.random.default_rng(seed)
    words = [rng.bit_generator.random_raw(samples).astype(np.uint64) for _ in range(analysis.NUM_WORDS)]
    first = analysis.rounds_np(words, num_rounds)
    second = analysis.rounds_np([w ^ np.uint64(d) for w, d in zip(words, input_difference)], num_rounds)
    differences = np.stack([a ^ b for a, b in zip(first, second)], axis=1)
    values, counts = np.unique(differences, axis=0, return_counts=True)
    order = np.argsort(counts)[::-1][:top]
    return [dict(frequency=float(counts[i] / samples), difference=[int(v) for v in values[i]]) for i in order]


def light_routes(kind, num_rounds, bound, shorter, count, log=print):
    """Up to count routes of weight <= bound, each with a different start and end, from direct
    solver queries. They are light but not necessarily the lightest. Returns (weight, route) pairs."""
    model, start_vars, end_vars = analysis.build_model(kind, num_rounds)
    per_round = len(model.weight_vars) // num_rounds
    for length, weight in shorter.items():
        if 0 < weight and length < num_rounds:
            for first in range(num_rounds - length + 1):
                window = model.weight_vars[first * per_round:(first + length) * per_round]
                model.at_least(window, weight, ("window", length, first))
    totalizer = ITotalizer(lits=model.weight_vars, ubound=bound + 1, top_id=model.pool.top)
    weigh = analysis.lm_weight if kind == "differential" else analysis.wallen_weight
    endpoint_vars = [bit for word in start_vars + end_vars for bit in word]
    found = []
    try:
        with Solver(name="cadical153", bootstrap_with=model.clauses + totalizer.cnf.clauses) as solver:
            while len(found) < count:
                started = time.time()
                if not solver.solve(assumptions=[-totalizer.rhs[bound]]):
                    break
                true_vars = {v for v in solver.get_model() if v > 0}
                weight = 0
                for words in model.additions:
                    valid, piece = weigh(*(analysis.word_value(true_vars, word) for word in words))
                    assert valid, "the model allowed a step that cannot happen"
                    weight += piece
                found.append((weight, dict(start=[analysis.word_value(true_vars, w) for w in start_vars],
                                           end=[analysis.word_value(true_vars, w) for w in end_vars])))
                log(f"{kind}, {num_rounds} rounds: found a route of weight {weight} ({time.time() - started:.1f} s)")
                solver.add_clause([-v if v in true_vars else v for v in endpoint_vars])   # new endpoints next time
    finally:
        totalizer.delete()
    return found


def gain_bits(measured, weight):
    """How many bits the real probability or correlation beats the single route by."""
    return math.log2(measured * 2 ** weight) if measured > 0 else None


def clustering(binary, linear_routes=8, log=print):
    """Light routes, then how much every other route between the same endpoints adds."""
    rows = []
    weight, route = analysis.lightest_route("differential", 3, proven={1: 0, 2: 2}, log=log)
    probability, hits = measure_differential(binary, 3, route, log2_pairs=30)
    rows.append(dict(kind="differential", rounds=3, route_weight=weight, route_is_lightest=True, measured=probability,
                     hits=hits, gain_bits=gain_bits(probability, weight),
                     most_likely_outputs=most_likely_outputs(3, route["start"]), route=route))
    log(rows[-1])
    # The lightest 4-round route weighs at least 22, and pinning it down takes hours; a light one will do.
    for weight, route in light_routes("differential", 4, 28, DIFFERENTIAL_BOUNDS, 1, log=log):
        log2_pairs = max(28, min(34, weight + 6))
        probability, hits = measure_differential(binary, 4, route, log2_pairs=log2_pairs)
        rows.append(dict(kind="differential", rounds=4, route_weight=weight, route_is_lightest=False,
                         log2_pairs=log2_pairs, measured=probability, hits=hits,
                         gain_bits=gain_bits(probability, weight), route=route))
        log(rows[-1])
    for weight, route in light_routes("linear", 3, 12, LINEAR_BOUNDS, linear_routes, log=log):
        correlation = measure_linear(binary, 3, route, log2_samples=32)
        rows.append(dict(kind="linear", rounds=3, route_weight=weight, route_is_lightest=False, measured=correlation,
                         gain_bits=gain_bits(abs(correlation), weight), route=route))
        log(rows[-1])
    return rows


# ---------------------------------------------------------------- cubes, rotational pairs, the inverse

def cube_tests(binary, dimensions=(8, 12, 16, 20, 24), random_cubes=4, keys=20, first_round=2, last_round=8,
               seed=7, log=print):
    """Cube tests round by round, until two rounds in a row show no structure at any size."""
    rows, quiet_rounds = [], 0
    for num_rounds in range(first_round, last_round + 1):
        structure = False
        for dimension in dimensions:
            for mode, count in (("random", random_cubes), ("n0low", 1), ("n1low", 1)):
                results = run_helper(binary, "cube", num_rounds, dimension, count, keys, seed, mode)
                seed += 1
                row = dict(rounds=num_rounds, dimension=dimension, mode=mode, cubes=count, keys=keys,
                           cubes_with_constant_bits=sum(r["same_for_every_key"] > 0 for r in results),
                           most_constant_bits=max(r["same_for_every_key"] for r in results))
                structure |= row["cubes_with_constant_bits"] > 0
                rows.append(row)
                log(row)
        quiet_rounds = 0 if structure else quiet_rounds + 1
        if quiet_rounds == 2:
            break
    return rows


def rotational_tests(binary, rounds_list=(1, 2, 3, 4), log2_samples=28, seed=11):
    """How often rotate-by-one pairs survive; 'independent' is the rate if the five additions of
    each round behaved independently (3/8 each)."""
    rows = []
    for num_rounds in rounds_list:
        out = run_helper(binary, "rotational", num_rounds, log2_samples, seed + num_rounds)
        rows.append(dict(rounds=num_rounds, samples=out["samples"],
                         without_constants=out["without_constants"] / out["samples"],
                         with_constants=out["with_constants"] / out["samples"],
                         independent=0.375 ** (5 * num_rounds)))
    return rows


def rotate_right_np(x, amount):
    return (x >> np.uint64(amount)) | (x << np.uint64(analysis.WORD_BITS - amount))


def inverse_round_np(words, round_index):
    words[0] = words[0] ^ np.uint64(analysis.ROUND_CONSTANTS[round_index])
    for (x, y, z), rotation in reversed(list(zip(analysis.STEPS, analysis.ROTATIONS))):
        words[z] = rotate_right_np(words[z], rotation) ^ words[x]
        words[x] = words[x] - words[y]


def inverse_undoes_p(samples=1000, seed=3, num_rounds=32):
    rng = np.random.default_rng(seed)
    words = [rng.bit_generator.random_raw(samples).astype(np.uint64) for _ in range(analysis.NUM_WORDS)]
    state = analysis.rounds_np(words, num_rounds)
    for round_index in reversed(range(num_rounds)):
        inverse_round_np(state, round_index)
    return all(np.array_equal(a, b) for a, b in zip(state, words))


def inverse_mixing(max_rounds=6, samples=4000, seed=321, chunk=32, last_round=31):
    """rates[r, i, j]: how often flipping bit i of P's output flips bit j after r + 1 inverse rounds."""
    rng = np.random.default_rng(seed)
    bits_total = analysis.STATE_BITS
    rates = np.zeros((max_rounds, bits_total, bits_total))
    for first_bit in range(0, bits_total, chunk):
        a = [rng.bit_generator.random_raw(chunk * samples).astype(np.uint64) for _ in range(analysis.NUM_WORDS)]
        b = [w.copy() for w in a]
        for j in range(chunk):
            bit = first_bit + j
            b[bit // 64][j * samples:(j + 1) * samples] ^= np.uint64(1) << np.uint64(bit % 64)
        for r in range(max_rounds):
            inverse_round_np(a, last_round - r)
            inverse_round_np(b, last_round - r)
            for word in range(analysis.NUM_WORDS):
                difference = (a[word] ^ b[word]).reshape(chunk, samples)
                bits = np.unpackbits(difference.view(np.uint8).reshape(chunk, samples, 8), axis=2, bitorder="little")
                rates[r, first_bit:first_bit + chunk, word * 64:(word + 1) * 64] = bits.sum(axis=1) / samples
    return rates


# ---------------------------------------------------------------- report

def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", nargs="?", default="bounds",
                        choices=["bounds", "clustering", "cubes", "rotational", "inverse"])
    parser.add_argument("--save", help="also write the results to this JSON file")
    args = parser.parse_args()
    results = {}

    if args.what == "bounds":
        results = dict(boomerang_rounds=boomerang_reach(), differential_linear_rounds=differential_linear_reach())
        print(f"Boomerang: at most {results['boomerang_rounds']} rounds (with {FREE_MIDDLE_ROUNDS} free middle rounds)")
        print(f"Differential-linear: at most {results['differential_linear_rounds']} rounds "
              f"(with {FREE_MIDDLE_ROUNDS} free middle rounds)")
    elif args.what == "inverse":
        assert inverse_undoes_p(), "the inverse rounds do not undo P"
        samples = 4000
        rows = analysis.mixing_summary(inverse_mixing(samples=samples), samples)
        print("Inverse permutation, bit mixing (4000 random inputs per input bit)")
        for row in rows:
            print(f"  {row['rounds']} rounds: {row['pairs_mixed']:.2%} of pairs fully mixed, worst bias {row['worst_bias']:.3f}")
        results = dict(inverse_mixing=rows)
    else:
        with tempfile.TemporaryDirectory() as folder:
            binary = build_helper(folder)
            if args.what == "clustering":
                results = dict(clustering=clustering(binary))
            elif args.what == "cubes":
                results = dict(cubes=cube_tests(binary))
            else:
                rows = rotational_tests(binary)
                for row in rows:
                    print(row)
                cost = rotational_cost_per_round(rows)
                results = dict(rotational=rows, bits_per_round=cost, rotational_rounds=rotational_reach(cost))
                print(f"Rotational pairs cost {cost:.2f} bits per round without constants, so they could survive "
                      f"at most {results['rotational_rounds']} rounds; the round constants break them outright")
    if args.save:
        with open(args.save, "w") as handle:
            json.dump(results, handle, indent=2)


if __name__ == "__main__":
    main()
