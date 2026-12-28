"""
Sponge-320: a homemade authenticated cipher built on a 320-bit add-rotate-XOR permutation.
A learning project that no cryptographer has reviewed: do not use it to protect real data.

The permutation P
-----------------
State: five 64-bit words w[0..4]. One round runs five steps, then adds a constant:

    for k in 0, 1, 2, 3, 4:
        x, y, z = k, (k + 1) % 5, (k + 3) % 5
        w[x] = w[x] + w[y]                               (mod 2^64)
        w[z] = rotate_left(w[z] XOR w[x], ROTATIONS[k])
    w[0] = w[0] XOR ROUND_CONSTANTS[round]

ROUND_CONSTANTS[i] = 0x9E3779B97F4A7C15 * (i + 1) mod 2^64 (multiples of the golden ratio).
Each step is the same add-XOR-rotate move as the 64-bit toy's round, and every word is
added to once and rotated once per round.

ROTATIONS = (39, 11, 7, 44, 58): of 31 candidate sets screened with proven route searches,
it tied for the best 3-round bounds and spread a flipped bit the fastest.
NUM_ROUNDS = 32: proven searches give no differential route lighter than weight 9 over
3 rounds or 22 over 4, and no linear route lighter than 10 over 3. Splitting longer routes
into those pieces proves that no single route beats 2^-128 (differential) from round 24,
or a correlation of 2^-64 (linear) from round 21. Routes that add up into one differential
or linear approximation were measured too (sponge320_attacks.py): 32 rounds clears both
targets unless they gain more than 6 bits per 4 rounds or 3.8 bits per 3 rounds.

The mode (Ascon-style duplex sponge)
------------------------------------
rate     = w[0] (64 bits)           capacity = w[1..4] (256 bits)
key      = 128 bits                 nonce    = 128 bits         tag = 128 bits
Words are read from bytes big-endian.

    initialize:  w = (IV, K0, K1, N0, N1); P; w[3] ^= K0; w[4] ^= K1
    header:      for each padded 8-byte block: w[0] ^= block; P.  Then w[4] ^= 1
    message:     for each padded block: w[0] ^= block, and w[0] is the ciphertext block;
                 P between blocks (not after the last one)
    finalize:    w[1] ^= K0; w[2] ^= K1; P; tag = (w[3] ^ K0, w[4] ^ K1)

Padding is 10*: append 0x80, then zeros up to a whole block. IV holds the key size, the
rate and the round count. Never reuse a nonce with the same key.

Reduced-round variants (for cryptanalysis only)
-----------------------------------------------
P_R is the first R rounds of P, with round constants 0 to R - 1. A variant runs P_a for
initialization, P_b between data blocks and P_c for finalization: rounds=(a, b, c).
Sponge-320 itself is (32, 32, 32). The IV records the variant: key bits, rate bits, a,
then 32 - b and 32 - c (both 0 in Sponge-320 itself), then three zero bytes, so the full
design's IV and test vectors are unchanged.

Run `python3 sponge320.py` to run the tests and print the test vectors.
"""

import hmac
import random

WORD_BITS = 64
WORD_MASK = (1 << WORD_BITS) - 1
NUM_WORDS = 5
ROTATIONS = (39, 11, 7, 44, 58)
NUM_ROUNDS = 32
STEPS = [(k, (k + 1) % NUM_WORDS, (k + 3) % NUM_WORDS) for k in range(NUM_WORDS)]
ROUND_CONSTANTS = [(0x9E3779B97F4A7C15 * (i + 1)) & WORD_MASK for i in range(NUM_ROUNDS)]

RATE_BYTES = 8
KEY_BYTES = 16
NONCE_BYTES = 16
TAG_BYTES = 16
FULL_ROUNDS = (NUM_ROUNDS, NUM_ROUNDS, NUM_ROUNDS)   # rounds of P for initialization, data, finalization


def check_rounds(rounds):
    if len(rounds) != 3 or not all(isinstance(r, int) and 1 <= r <= NUM_ROUNDS for r in rounds):
        raise ValueError(f"rounds must be three whole numbers from 1 to {NUM_ROUNDS}")
    return tuple(rounds)


def initial_value(rounds=FULL_ROUNDS):
    """Key bits, rate bits, initialization rounds, rounds removed from data processing and
    from finalization (both 0 in Sponge-320 itself), then three zero bytes."""
    init_rounds, data_rounds, final_rounds = check_rounds(rounds)
    return ((KEY_BYTES * 8 << 56) | (RATE_BYTES * 8 << 48) | (init_rounds << 40)
            | ((NUM_ROUNDS - data_rounds) << 32) | ((NUM_ROUNDS - final_rounds) << 24))


INITIAL_VALUE = initial_value()


# ---------------------------------------------------------------- permutation

def rotate_left(value, amount):
    return ((value << amount) | (value >> (WORD_BITS - amount))) & WORD_MASK


def rotate_right(value, amount):
    return rotate_left(value, WORD_BITS - amount)


def permute(state, num_rounds=NUM_ROUNDS):
    """P, or P_R for num_rounds = R: the first R rounds, with round constants 0 to R - 1."""
    w = list(state)
    for round_constant in ROUND_CONSTANTS[:num_rounds]:
        for (x, y, z), rotation in zip(STEPS, ROTATIONS):
            w[x] = (w[x] + w[y]) & WORD_MASK
            w[z] = rotate_left(w[z] ^ w[x], rotation)
        w[0] ^= round_constant
    return w


def permute_inverse(state, num_rounds=NUM_ROUNDS):
    w = list(state)
    for round_constant in reversed(ROUND_CONSTANTS[:num_rounds]):
        w[0] ^= round_constant
        for (x, y, z), rotation in reversed(list(zip(STEPS, ROTATIONS))):
            w[z] = rotate_right(w[z], rotation) ^ w[x]
            w[x] = (w[x] - w[y]) & WORD_MASK
    return w


# ---------------------------------------------------------------- mode

def pad(data):
    """10* padding: append 0x80, then zeros up to a whole block."""
    padded = data + b"\x80"
    return padded + b"\x00" * (-len(padded) % RATE_BYTES)


def split_blocks(data):
    return [int.from_bytes(data[offset:offset + RATE_BYTES], "big") for offset in range(0, len(data), RATE_BYTES)]


def split_two_words(data):
    return int.from_bytes(data[:8], "big"), int.from_bytes(data[8:16], "big")


def initialize(key, nonce, rounds=FULL_ROUNDS):
    if len(key) != KEY_BYTES:
        raise ValueError(f"key must be {KEY_BYTES} bytes")
    if len(nonce) != NONCE_BYTES:
        raise ValueError(f"nonce must be {NONCE_BYTES} bytes")
    key0, key1 = split_two_words(key)
    nonce0, nonce1 = split_two_words(nonce)
    state = permute([initial_value(rounds), key0, key1, nonce0, nonce1], rounds[0])
    state[3] ^= key0
    state[4] ^= key1
    return state, key0, key1


def absorb_header(state, header, rounds=FULL_ROUNDS):
    if header:
        for block in split_blocks(pad(header)):
            state[0] ^= block
            state = permute(state, rounds[1])
    state[4] ^= 1   # domain separation: the header is done, the message starts
    return state


def finalize(state, key0, key1, rounds=FULL_ROUNDS):
    state[1] ^= key0
    state[2] ^= key1
    state = permute(state, rounds[2])
    return (state[3] ^ key0).to_bytes(8, "big") + (state[4] ^ key1).to_bytes(8, "big")


def encrypt(key, nonce, header, plaintext, rounds=FULL_ROUNDS):
    """Return (ciphertext, tag). The ciphertext has the same length as the plaintext.
    rounds=(a, b, c) picks a reduced-round variant; leave it out for Sponge-320 itself."""
    rounds = check_rounds(rounds)
    state, key0, key1 = initialize(key, nonce, rounds)
    state = absorb_header(state, header, rounds)
    message_blocks = split_blocks(pad(plaintext))
    ciphertext = bytearray()
    for block in message_blocks[:-1]:
        state[0] ^= block
        ciphertext += state[0].to_bytes(RATE_BYTES, "big")
        state = permute(state, rounds[1])
    state[0] ^= message_blocks[-1]
    ciphertext += state[0].to_bytes(RATE_BYTES, "big")[:len(plaintext) % RATE_BYTES]
    return bytes(ciphertext), finalize(state, key0, key1, rounds)


def decrypt(key, nonce, header, ciphertext, tag, rounds=FULL_ROUNDS):
    """Return the plaintext, or raise ValueError if anything was changed."""
    rounds = check_rounds(rounds)
    state, key0, key1 = initialize(key, nonce, rounds)
    state = absorb_header(state, header, rounds)
    whole_blocks_length = len(ciphertext) - len(ciphertext) % RATE_BYTES
    plaintext = bytearray()
    for offset in range(0, whole_blocks_length, RATE_BYTES):
        cipher_block = int.from_bytes(ciphertext[offset:offset + RATE_BYTES], "big")
        plaintext += (state[0] ^ cipher_block).to_bytes(RATE_BYTES, "big")
        state[0] = cipher_block
        state = permute(state, rounds[1])
    last_cipher_bytes = ciphertext[whole_blocks_length:]
    rate_bytes = state[0].to_bytes(RATE_BYTES, "big")
    last_plain_bytes = bytes(c ^ r for c, r in zip(last_cipher_bytes, rate_bytes))
    state[0] ^= int.from_bytes(pad(last_plain_bytes), "big")
    expected_tag = finalize(state, key0, key1, rounds)
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("authentication failed: ciphertext, header, nonce, tag or key is wrong")
    return bytes(plaintext + last_plain_bytes)


# ---------------------------------------------------------------- tests

def flip_bit(data, rng):
    if not data:
        return data + b"\x00"
    position = rng.randrange(len(data) * 8)
    changed = bytearray(data)
    changed[position // 8] ^= 1 << (position % 8)
    return bytes(changed)


def run_tests(trials=2000, seed=2026):
    rng = random.Random(seed)
    results = {}

    # 1. P can be undone exactly, so it is a permutation, as a sponge needs
    for _ in range(trials):
        state = [rng.getrandbits(WORD_BITS) for _ in range(NUM_WORDS)]
        assert permute_inverse(permute(state)) == state
    results["P undone exactly"] = trials

    # 2. Every message decrypts back to itself, including every length around block edges
    lengths = list(range(0, 3 * RATE_BYTES + 2)) + [rng.randrange(0, 200) for _ in range(trials)]
    for length in lengths:
        key, nonce = rng.randbytes(KEY_BYTES), rng.randbytes(NONCE_BYTES)
        header, plaintext = rng.randbytes(rng.randrange(0, 3 * RATE_BYTES)), rng.randbytes(length)
        ciphertext, tag = encrypt(key, nonce, header, plaintext)
        assert len(ciphertext) == len(plaintext) and len(tag) == TAG_BYTES
        assert decrypt(key, nonce, header, ciphertext, tag) == plaintext
    results["round trips"] = len(lengths)

    # 3. Any change is caught
    tamper_kinds = ["ciphertext bit", "tag bit", "header bit", "nonce bit", "key bit",
                    "ciphertext cut short", "ciphertext extended"]
    accepted = {kind: 0 for kind in tamper_kinds}
    for _ in range(trials):
        key, nonce = rng.randbytes(KEY_BYTES), rng.randbytes(NONCE_BYTES)
        header, plaintext = rng.randbytes(rng.randrange(1, 20)), rng.randbytes(rng.randrange(1, 60))
        ciphertext, tag = encrypt(key, nonce, header, plaintext)
        for kind in tamper_kinds:
            arguments = dict(key=key, nonce=nonce, header=header, ciphertext=ciphertext, tag=tag)
            if kind == "ciphertext cut short":
                arguments["ciphertext"] = ciphertext[:-1]
            elif kind == "ciphertext extended":
                arguments["ciphertext"] = ciphertext + bytes([rng.randrange(256)])
            else:
                field = kind.split()[0]
                arguments[field] = flip_bit(arguments[field], rng)
            try:
                decrypt(**arguments)
                accepted[kind] += 1
            except ValueError:
                pass
    results["tampered messages tried"] = trials * len(tamper_kinds)
    results["tampered messages accepted"] = sum(accepted.values())
    assert sum(accepted.values()) == 0, accepted

    # 4. What a reused nonce leaks: matching first blocks show as matching ciphertext, and
    #    the first block where two messages differ leaks the XOR of the two plaintext blocks
    leaks = 0
    for _ in range(trials):
        key, nonce, header = rng.randbytes(KEY_BYTES), rng.randbytes(NONCE_BYTES), b"hdr"
        shared_block = rng.randbytes(RATE_BYTES)
        first = shared_block + rng.randbytes(2 * RATE_BYTES)
        second = shared_block + rng.randbytes(2 * RATE_BYTES)
        first_ciphertext, _ = encrypt(key, nonce, header, first)
        second_ciphertext, _ = encrypt(key, nonce, header, second)
        prefix_equal = first_ciphertext[:RATE_BYTES] == second_ciphertext[:RATE_BYTES]
        span = slice(RATE_BYTES, 2 * RATE_BYTES)
        xor_leaks = (bytes(a ^ b for a, b in zip(first_ciphertext[span], second_ciphertext[span]))
                     == bytes(a ^ b for a, b in zip(first[span], second[span])))
        leaks += prefix_equal and xor_leaks
    results["nonce reused: first differing block leaked its XOR"] = f"{leaks} of {trials}"
    assert leaks == trials

    # 5. One flipped input bit changes about half of P's 320 output bits
    changed_bits = []
    for _ in range(trials):
        state = [rng.getrandbits(WORD_BITS) for _ in range(NUM_WORDS)]
        flipped = list(state)
        position = rng.randrange(NUM_WORDS * WORD_BITS)
        flipped[position // WORD_BITS] ^= 1 << (position % WORD_BITS)
        out_a, out_b = permute(state), permute(flipped)
        changed_bits.append(sum(bin(a ^ b).count("1") for a, b in zip(out_a, out_b)))
    mean_changed = sum(changed_bits) / len(changed_bits)
    results["P avalanche: mean output bits changed (of 320)"] = round(mean_changed, 2)
    assert abs(mean_changed - 160) < 1.5

    # 6. Known answers, so another implementation (or a later change) can be checked
    for key, nonce, header, plaintext, expected_ciphertext, expected_tag in TEST_VECTORS:
        assert encrypt(key, nonce, header, plaintext) == (expected_ciphertext, expected_tag)
    results["test vectors matched"] = len(TEST_VECTORS)

    # 7. Reduced-round variants undo and round-trip too, and differ from the full design
    variants = [(r, NUM_ROUNDS, NUM_ROUNDS) for r in (3, 4, 6, 8, 12, 16)]
    variants += [(NUM_ROUNDS, NUM_ROUNDS, r) for r in (3, 4, 6, 8, 12, 16)]
    for rounds in variants:
        state = [rng.getrandbits(WORD_BITS) for _ in range(NUM_WORDS)]
        assert permute_inverse(permute(state, rounds[0]), rounds[0]) == state
        key, nonce = rng.randbytes(KEY_BYTES), rng.randbytes(NONCE_BYTES)
        header, plaintext = rng.randbytes(rng.randrange(0, 20)), rng.randbytes(rng.randrange(0, 40))
        ciphertext, tag = encrypt(key, nonce, header, plaintext, rounds)
        assert decrypt(key, nonce, header, ciphertext, tag, rounds) == plaintext
        assert (ciphertext, tag) != encrypt(key, nonce, header, plaintext)
    results["reduced-round variants checked"] = len(variants)
    return results


COUNTING_KEY = bytes(range(16))
COUNTING_NONCE = bytes(range(16, 32))
TEST_VECTORS = [
    # key, nonce, header, plaintext, ciphertext, tag   (sponge320.c prints the same four)
    (COUNTING_KEY, COUNTING_NONCE, b"", b"",
     bytes.fromhex(""),
     bytes.fromhex("89c114f53b135fc8fcca53e6d6c8356d")),
    (COUNTING_KEY, COUNTING_NONCE, b"header", b"hello, sponge!",
     bytes.fromhex("47483da7d38dbb2414d227fa33b3"),
     bytes.fromhex("dd9a1a8e00e2215ec0b41189e354bf25")),
    (COUNTING_KEY, COUNTING_NONCE, b"CAIS2027", bytes(range(32)),
     bytes.fromhex("0d954b7764d8293341c3a3c8344eaba2ad20037ddec224fb6ddc6f8bd2db9c17"),
     bytes.fromhex("c339e63351ae351b451a7fb6a43a95ee")),
    (b"\xff" * 16, b"\x00" * 16, bytes(0xa0 + i for i in range(17)), bytes((i * 7 + 3) & 0xff for i in range(100)),
     bytes.fromhex("d778732aefda208145088fbf247e919548132ee2d1f1933a72d6de21caade37fa282f61e56fbd822372556804bd2b360"
                   "b4e6b3069e5f4e96e6a003c1c8ed4fd1cab9f10b37a45479c3e8ee1d85d431b9753413cfc3c38cfcaa00e2e7cc6c7fb3"
                   "d0da5f52"),
     bytes.fromhex("2f8bcca37e61b148e5de4267c108b313")),
]


def print_test_vectors():
    for number, (key, nonce, header, plaintext, _, _) in enumerate(TEST_VECTORS, 1):
        ciphertext, tag = encrypt(key, nonce, header, plaintext)
        print(f"vector {number}: key={key.hex()} nonce={nonce.hex()} header={header.hex() or '(empty)'}")
        print(f"    plaintext={plaintext.hex() or '(empty)'}")
        print(f"    ciphertext={ciphertext.hex() or '(empty)'}")
        print(f"    tag={tag.hex()}")


if __name__ == "__main__":
    for name, value in run_tests().items():
        print(f"{name}: {value}")
    print()
    print_test_vectors()
