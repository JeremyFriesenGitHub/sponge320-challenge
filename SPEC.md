# Sponge-320 specification (draft)

Dec 25, 2026 · @Jeremy Friesen

## Status

Sponge-320 is a learning design, grown step by step from a 64-bit toy cipher. No cryptographer has reviewed it, so it must not protect real data.

This document specifies the permutation P and the authenticated-encryption mode built on it, records how each parameter was chosen and what was measured, and gives test vectors so any implementation can be checked against the reference code.

The reference code comes in eleven files:

- sponge320.py: the Python reference, with its tests
- sponge320.c: an independent C version
- cross\_check.py: runs both versions on the same inputs and compares every byte
- sponge320\_analysis.py: the route searches and mixing measurements behind the parameters
- sponge320\_attacks.py and sponge320\_attacks.c: the tests of attacks beyond single routes
- sponge320\_challenge.py: the reduced-round challenge’s generator, request oracle and public checks
- sponge320\_breaks.c and sponge320\_sat.py: the second round of attacks (bit-flip biases, rotational-XOR, integrals, impossible differentials, forgery and key-setup routes, SAT solving)
- sponge320\_k3\_attack.py and sponge320\_dl\_masks.c: the chosen-nonce key recovery on the 3-round key-setup tier (K3), and the 4-round bias scan that shows where it stops

## Parameters

Sponge-320 encrypts and authenticates a message with a 128-bit key and nonce, using one 320-bit permutation P of 32 rounds for every call.

| Parameter | Value |
| --- | --- |
| State | 320 bits: five 64-bit words, w0 to w4 |
| Rate / capacity | 64 bits (w0) / 256 bits (w1 to w4) |
| Key / nonce / tag | 128 bits each |
| Rounds of P | 32 |
| Rotations, steps 1 to 5 | 39, 11, 7, 44, 58 |
| Round constant, round i | 0x9E3779B97F4A7C15 × (i + 1) mod 2^64 |
| IV | 0x8040200000000000 |
| Byte order | Big-endian 64-bit words |

## The permutation P

P updates five 64-bit words w0 to w4. Each round runs the same five add-XOR-rotate steps, then XORs a round constant into w0, and P repeats this for the round count in the parameters table.

| Step | Add | XOR, then rotate left |
| --- | --- | --- |
| 1 | w0 = w0 + w1 | w3 = (w3 XOR w0) <<< 39 |
| 2 | w1 = w1 + w2 | w4 = (w4 XOR w1) <<< 11 |
| 3 | w2 = w2 + w3 | w0 = (w0 XOR w2) <<< 7 |
| 4 | w3 = w3 + w4 | w1 = (w1 XOR w3) <<< 44 |
| 5 | w4 = w4 + w0 | w2 = (w2 XOR w4) <<< 58 |

After step 5, round i sets w0 = w0 XOR c(i), where c(i) = 0x9E3779B97F4A7C15 × (i + 1) mod 2^64 and i counts from 0. Additions are mod 2^64, and <<< rotates a 64-bit word left.

Every word is added to once and XOR-rotated once per round. Each step is the toy cipher’s add-XOR-rotate move, repeated around a ring of five words.

P can be undone exactly, so it is a permutation. To invert a round, XOR c(i) into w0, then undo steps 5 to 1 with z = (z >>> r) XOR x, then x = x − y.

## The mode

Sponge-320 is a duplex sponge in the style of Ascon. Word w0 is the 64-bit rate that data passes through; w1 to w4 are the 256-bit capacity, which only P touches.

1. Initialize: set the state to (IV, K0, K1, N0, N1), apply P, then XOR K0 into w3 and K1 into w4.
2. Header: if there is one, pad it, and for each 8-byte block XOR it into w0 and apply P. Then XOR 1 into w4, even with no header.
3. Message: pad it. For each block, XOR it into w0 and output w0 as the ciphertext block. Apply P between blocks, not after the last. Cut the last ciphertext block to the message’s length.
4. Finalize: XOR K0 into w1 and K1 into w2, apply P, and output the tag (w3 XOR K0, w4 XOR K1).

- K0, K1 and N0, N1 are the 16-byte key and nonce split into two words. All words are read and written big-endian.
- Padding appends 0x80, then zero bytes up to a multiple of 8. A message is always padded, so an empty message is one block; an empty header is skipped entirely.
- IV is the key size in bits (0x80), the rate in bits (0x40) and the round count, each one byte, followed by five zero bytes.
- Decryption runs the same steps, but after recovering each plaintext block it puts the ciphertext block into w0. It compares tags in constant time and releases no plaintext unless they match.

## Security goals and usage rules

The target is 128-bit security for both secrecy and authenticity, provided each nonce is used once per key.

- Never reuse a nonce under the same key. A reused nonce shows which leading blocks two messages share, and leaks the XOR of the first block where they differ; the tests confirm both.
- Encrypt at most 2^64 blocks under one key. The 256-bit capacity limits generic attacks to about 2^128 work.
- Use the full 128-bit tag; shorter tags are not specified.
- Use uniformly random keys. Related-key attacks are outside the goals.
- Release plaintext only after the tag check passes.

## How the rotations and round count were chosen

Both come from SAT-solver searches that find the cheapest attack route through P and prove nothing cheaper exists. A route’s weight w means it works 1 time in 2^w (differential) or has correlation 2^-w (linear).

**Rotations.** 31 rotation sets were screened: 30 random and one first guess. All had a best 2-round route of weight 2 in both attacks. The best 3-round differential route weighed 9 in 28 sets and 8 in three, which were dropped. Among the 28, (39, 11, 7, 44, 58) spread a flipped bit the fastest: 31.4% of input-output bit pairs were fully mixed after 2 rounds and 97.7% after 3, against 29.1% and 94.2% for the first guess. Every pair is fully mixed from round 4. A pair counts as fully mixed when flipping the input bit flips the output bit with probability within 5.5 standard errors of one half. Each input bit was tested on 4,000 random inputs; a stricter run with 20,000 also finds every pair mixed from round 4.

**Proven bounds for those rotations.** A ≥ marks a lower bound: the search ruled out every lighter route, then stopped. The 4-round linear bound follows from the 3-round one. Running sponge320\_analysis.py --full re-proves every value up to 4 rounds in about half an hour; the 5-round bound took a separate 15-minute search.

| Rounds | Lightest differential route | Lightest linear route |
| --- | --- | --- |
| 1 | 0 | 0 |
| 2 | 2 | 2 |
| 3 | 9 | ≥ 10 |
| 4 | ≥ 22 | ≥ 10 |
| 5 | ≥ 23 | Not searched |

**Round count.** A long route splits into consecutive pieces, and each piece weighs at least the bound for its length. Adding up the pieces proves that no differential route beats 2^-128 from round 24, and no linear route beats a correlation of 2^-64, which would need 2^128 inputs, from round 21. P uses 32, eight rounds over the proven minimum.

The split bound is conservative: a long route cannot be at its cheapest in every piece at once, so the lightest 31-round route is probably much heavier. Only longer searches can say by how much.

**Checks on the model.** The searches’ predictions were measured on the real round with 2^21 random inputs. Over 2 rounds, a weight-2 differential route held 24.97% of the time (predicted 25%), and a weight-2 linear route had correlation 0.2506 (predicted 0.25). Over 3 rounds, a weight-9 differential route held 0.195% of the time (predicted 0.195%).

**Why the early rounds are cheap.** A flip in bit 63 of an addition passes through with no carry to spread it, so an attacker can thread differences through the first rounds almost for free. Every add-rotate-XOR design has this property, and it is the reason for the high round count.

## Attacks beyond single routes

No attack tested here comes close to 32 rounds. Every attack actually carried out stops at 4 rounds or fewer, and the one practical break recovers the key when initialization has only 3 rounds; the larger numbers below are limits the analysis cannot rule out. The furthest is rotational pairs, at 26 rounds, and only with the round constants removed; with them, no rotated pair survives one round.

| Attack | How it was tested | What it reaches |
| --- | --- | --- |
| Routes adding up to one differential | Real probability over 2^30 to 2^34 random pairs | 3 rounds: +0.00 bits over its route. 4 rounds: +0.04 and +0.69 bits |
| Routes adding up to one linear approximation | Real correlation of 8 different 3-round approximations, 2^32 inputs each | +0.67 to +1.83 bits over their routes |
| Boomerang | Two differentials from the route table, squared, plus 2 free middle rounds | At most 16 rounds |
| Differential-linear | A differential, then a linear piece, from the route table, plus 2 free middle rounds | At most 15 rounds |
| Rotational pairs | 2^28 pairs with every word rotated by one bit, over 1 to 4 rounds | Without constants, 4.9 bits per round: at most 26 rounds. With them, none survived 1 round |
| Cube tests | First keystream word XORed over 2^8 to 2^24 nonces, for 20 keys each | Key-independent output bits at 2 rounds; none at 3 or 4 |
| Running P backwards | Bit mixing of the inverse permutation | Every bit pair reached by round 5, fully mixed by round 6 |
| Bit-flip biases (differential-linear, as in attacks on ChaCha) | Flip one input bit and measure every output bit: 2^20 pairs per bit over 1 to 8 rounds, then 2^26 for the 30 strongest bits | Biases up to 0.36 at 3 rounds; none at 4 (above 2^-8.5 for any bit, or 2^-11.5 for the 30 strongest) |
| Bit-flip biases on track K | Flip one nonce bit and measure the first ciphertext word: 2^22 pairs per bit at 3 rounds; 2^24 at 4 rounds, for two keys | 3 rounds: bias 0.36, so 128 chosen nonces suffice. 4 rounds: none above 2^-10.5 |
| Key recovery on track K | Chosen-nonce bit flips whose bias hangs on one key bit at a time, through the carries of round 1 | 3 rounds: the whole key from 959,488 chosen nonces in 3 minutes, on the challenge tier and on 24 test keys. 4 rounds: no bias to use; after a clean first round, no 1- or 2-bit output mask beat 2^-15.5 over 2^34 pairs |
| Rotational-XOR | Pairs with every word rotated by the same amount, all 63 amounts, 2^22 pairs each, over 1 to 6 rounds | Biased bits through 2 rounds, none at 3 above 2^-9.5. No pair stays exactly rotated for even 1 round |
| Integral (division property) | SAT search with the standard bit-level model, checked against real XOR-sums over 2^20 nonces | P: 48 balanced output bits at 4 rounds over 2^319 inputs, none at 5 or 6. Track K: balanced bits at 2 rounds, none at 3 or 4 even over all 2^128 nonces |
| Impossible differentials | SAT proof that no route joins one flipped input bit to one flipped output bit: 400 pairs per round count | 31 of 400 pairs at 4 rounds; none at 5, 6 or 7 |
| Forgery routes (track F) | Lightest route from a change in the last ciphertext block, through finalization, to the tag | 1 round: weight 3. 2 rounds: 36 to 40. 3 rounds: none found in 20 minutes, nor in 25 minutes from the bit that starts the best 2-round route, and at least 36 |
| Key-setup routes (track K) | Lightest route from a nonce change to the first ciphertext word | 2 rounds: weight 4. 3 rounds: 21 to 42. 4 rounds: none found in 15 minutes |
| SAT key recovery | Key bits as unknowns, three known first ciphertext words, CaDiCaL | 1 round: solved at once. 2 rounds: not solved in 10 minutes, with consecutive or random nonces |
| SAT puzzle (track P) | Free words as unknowns, first output word required to be zero | 3 rounds: not solved in 15 minutes, nor in three 25-minute runs with round 1 worked out by hand (one with only 64 bits left free) |

**Routes adding up.** A differential’s real probability sums every route between the same start and end, so it can beat the route table. For differentials it barely does: the lightest 3-round route measured 0.19539% against its own 0.19531%. Linear approximations gain more: the strongest measured 3-round correlation, 2^-9.17, beats the proven single-route bound of 2^-10. 32 rounds still clears both targets unless routes add up by more than 6 bits every 4 rounds (differential) or 3.8 bits every 3 rounds (linear). Both targets also assume 2^128 inputs, while the usage rules cap an attacker at 2^64 blocks per key.

**Boomerang and differential-linear.** Both join two shorter pieces, and the route table bounds each piece. A boomerang squares both probabilities, and a differential-linear attack squares the differential and raises the correlation to the fourth power. Even with 2 free rounds in the middle, neither reaches past 16 rounds within 2^128.

**Rotational pairs.** Without the constants, a state whose words are all rotated by one bit stays rotated through a round 2^-4.9 of the time, so it could last 26 rounds. Each round constant differs from its own rotation, which breaks the pair at once. An attack that tracks this damage (rotational-XOR) has to pay for a dense difference from every constant, on top of the 4.9 bits per round.

**Cube tests.** Cube attacks, which break reduced-round Ascon, sum an output over many nonces and look for sums that don’t depend on the key. At 2 rounds, up to all 64 output bits did. At 3 and 4 rounds, none did, for random cubes or cubes of the lowest nonce bits.

**Running P backwards.** Forwards, every input bit reaches every output bit by round 3; backwards, by round 5. Impossible-differential attacks need bits left untouched from both ends, so they can’t span more than about 6 rounds.

sponge320\_attacks.py and sponge320\_attacks.c rerun the first seven tests in this section; sponge320\_breaks.c and sponge320\_sat.py rerun the rest, and sponge320\_k3\_attack.py and sponge320\_dl\_masks.c rerun the key recovery and its 4-round check.

## Reduced-round variants and the challenge

Reduced-round variants exist only for cryptanalysis. A variant names its round counts as (a, b, c): a for initialization, b for each data step and c for finalization. The full design is (32, 32, 32).

- P\_R is the first R rounds of P, with round constants 0 to R − 1.
- The IV records the variant: byte 0 is 128 (key bits), byte 1 is 64 (rate bits), byte 2 is a, byte 3 is 32 − b, byte 4 is 32 − c and the last three bytes are zero. The full design keeps 0x8040200000000000; (8, 32, 32) gives 0x8040080000000000 and (32, 32, 8) gives 0x8040200018000000.

The [Sponge-320 challenge](https://claude.ai/artifact/EjDYhCMnugekBVBui1oH97) sets 18 targets, one per track at R = 3, 4, 6, 8, 12 and 16:

| Track | Rounds (a, b, c) | Goal | Generic cost |
| --- | --- | --- | --- |
| K, key recovery | (R, 32, 32) | The tier’s 128-bit key | 2^128 key guesses |
| F, forgery | (32, 32, R) | A nonce, header, ciphertext and tag that verify and that no dataset or answer contained | A 2^-128 chance per guess |
| P, permutation puzzle | P\_R alone | w0, w1, w2 such that P\_R(w0, w1, w2, C3, C4) starts with a zero word | 2^64 tries |

C3 and C4 are the first 16 bytes of SHA-256(“Sponge-320 v1.0 CICO”). Each keyed tier’s key and salt come from one secret seed, and only SHA-256 commitments to them are public, so no key can be swapped later. Every tier sits below the 23 rounds that the single-route bounds leave open. sponge320\_challenge.py builds the datasets, answers encryption requests and checks claims; challenge.json holds the commitments, the dataset hashes and a test vector for every variant.

A first test against the 3-round key-setup tier, through its request oracle: for 64 chosen nonce pairs differing only in bit 52 of N1, bit 16 of the first ciphertext word differed 54 times. Chance gives about 32, and the full cipher gave 30; 54 or more happens by chance with probability 1.0 × 10^-8. The test tells that tier apart from random.

The same bias breaks that tier. Round 1 forms X = rotl(N0 ⊕ A, 39) and Y = rotl(N1 ⊕ B, 11), where A = IV + K0 and B = K0 + K1, and adds them. Flipping bit p of Y changes only bit p of the sum when no carry moves, and the output is then clearly more biased.

With the low bits of rotl(A, 39) known, chosen nonces clear the low bits of X, so whether a carry moves depends on one new key bit. The bias reveals it, so A falls a bit at a time; flips of X then give B the same way, and the two top bits, which never touch a carry, are guessed and checked.

Through the request oracle the attack used 959,488 chosen nonces and 3 minutes, and try-key confirmed the key on all 128 records it checks. It also recovered all 24 test keys it was tried on, with 0.6 to 1.6 million queries each. Its tests need a strong bias over the 2 rounds after a clean first round. Over 3 such rounds, no 1- or 2-bit output mask showed a bias above 2^-15.5 in 2^34 pairs. Even the most common difference after round 2 turns up in only about 1 pair in 2^18, with no clear bias after it, so the expected bias is near 2^-21.5 or below. A search of 266,304 small nonce changes for one that keeps rounds 1 and 2 predictable did no better: the cheapest leaves 21 bits changed after round 2, which predicts a 4-round bias near 2^-17.6 at best. So the attack stops at 3 rounds.

As the designer’s own result it takes no credit. The challenge marks K3 as solved and publishes its key and salt, and sponge320\_k3\_attack.py reruns the attack.

## Tests and the second implementation

The Python reference (sponge320.py) passes every test below, and an independent C version (sponge320.c) produces identical test vectors.

| Test | Result |
| --- | --- |
| P undone exactly by its inverse | 2,000 of 2,000 random states |
| Encrypt then decrypt returns the message | 2,026 of 2,026, including every length from 0 to 25 bytes |
| Changed ciphertext, tag, header, nonce or key, or ciphertext cut or extended | 14,000 tried, 0 accepted |
| Reused nonce leaks the XOR of the first differing block | 2,000 of 2,000, as the spec warns |
| One flipped input bit changes P’s output | 160.22 of 320 bits on average |
| Known-answer test vectors | 4 of 4 |
| Reduced-round variants (tracks K and F at every tier): P\_R undone by its inverse, round trip, output differs from the full design | 12 of 12 |

For each test vector, the C version also checks a round trip, and that a changed tag is refused with its output wiped. cross\_check.py runs both versions on 1,325 inputs, and they agree byte for byte. The inputs cover every header length from 0 to 24 bytes with every message length from 0 to 40, plus 300 longer random ones. The C code runs clean under the address and undefined-behaviour sanitizers, and encrypts at about 117 MB/s on one core of a cloud server.

## Limitations and open questions

The analysis covers single differential routes and single linear routes, nothing more.

- No outside review. Treat every claim here as unverified until someone else attacks it.
- Measured but not proven: how much routes add up, the bit-flip biases and the cube tests. The integral search uses the standard division-property model, which misses some balanced bits, and several SAT searches stopped at their time limits. Not analysed: attacks that combine many differentials or linear approximations at once, and related keys.
- The 4- and 5-round differential and 3- and 4-round linear searches stop at lower bounds, not at the lightest routes. Exact values could prove that fewer rounds suffice.
- Every call to P uses 32 rounds. Ascon uses fewer rounds while absorbing data; that saving was not analysed here.
- The C code has no tables and no branches on secret data, compares tags in constant time, and wipes its output when a tag is wrong. The Python reference is not constant-time.
- The reduced-round challenge opened on 27 December 2026 and runs to 31 December 2027.

## Test vectors

All values are hex. Vectors 3 and 4 exercise whole-block and multi-block header and message.

```text
Vector 1
key        000102030405060708090a0b0c0d0e0f
nonce      101112131415161718191a1b1c1d1e1f
header     (empty)
plaintext  (empty)
ciphertext (empty)
tag        89c114f53b135fc8fcca53e6d6c8356d

Vector 2
key        000102030405060708090a0b0c0d0e0f
nonce      101112131415161718191a1b1c1d1e1f
header     686561646572
plaintext  68656c6c6f2c2073706f6e676521
ciphertext 47483da7d38dbb2414d227fa33b3
tag        dd9a1a8e00e2215ec0b41189e354bf25

Vector 3
key        000102030405060708090a0b0c0d0e0f
nonce      101112131415161718191a1b1c1d1e1f
header     4341495332303237
plaintext  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
ciphertext 0d954b7764d8293341c3a3c8344eaba2ad20037ddec224fb6ddc6f8bd2db9c17
tag        c339e63351ae351b451a7fb6a43a95ee

Vector 4
key        ffffffffffffffffffffffffffffffff
nonce      00000000000000000000000000000000
header     a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0
plaintext  030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8
ciphertext d778732aefda208145088fbf247e919548132ee2d1f1933a72d6de21caade37fa282f61e56fbd822372556804bd2b360b4e6b3069e5f4e96e6a003c1c8ed4fd1cab9f10b37a45479c3e8ee1d85d431b9753413cfc3c38cfcaa00e2e7cc6c7fb3d0da5f52
tag        2f8bcca37e61b148e5de4267c108b313
```
