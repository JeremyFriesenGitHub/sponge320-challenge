# Sponge-320 v1.0 reduced-round challenge

> **Learning project.** Sponge-320 has had no outside review. Don't protect real data with it.

Sponge-320 is an authenticated cipher built on a 320-bit permutation with 32 rounds (see `SPEC.md`). This challenge cuts the rounds to 3, 4, 6, 8, 12 or 16 and asks for a key, a forged tag or a solution to a permutation puzzle. That makes 18 targets. The designer's own attack has already solved K3 (see `SPEC.md`), so 17 are open.

| Track | Rounds (init, data, final) | Goal | Generic cost |
| --- | --- | --- | --- |
| K, key recovery | (R, 32, 32) | The tier's 128-bit key | 2^128 key guesses |
| F, forgery | (32, 32, R) | A nonce, header, ciphertext and tag that verify and that no dataset or answer of ours contained | A 2^-128 chance per guess |
| P, permutation puzzle | P_R alone | w0, w1, w2 such that P_R(w0, w1, w2, C3, C4) starts with a zero word | 2^64 tries |

C3 = `cd6ad9e1c18d8ef9` and C4 = `e05adc59405cfb76`, the first 16 bytes of SHA-256("Sponge-320 v1.0 CICO"). P_R is the first R rounds of P; see `SPEC.md` for how a variant's IV records its rounds.

## Files

| File | What it holds |
| --- | --- |
| `challenge.json` | The key commitments, every dataset's SHA-256 and a test vector for every variant |
| `data/K_Rxx_structured.bin` | Track K, 65,536 records of 24 bytes: ciphertext (8) then tag (16). Record i encrypts 8 zero bytes with an empty header under nonce = `nonce_prefix` (in `challenge.json`) followed by i as 2 big-endian bytes |
| `data/K_Rxx_random.bin`, `data/F_Rxx_random.bin` | 4,096 records of 64 bytes: nonce, plaintext, ciphertext and tag, 16 bytes each, empty header |
| `sponge320.py` | The reference cipher, with every reduced-round variant |
| `sponge320_challenge.py` | Dataset reader, claim checks and the organizer's tools |
| `sponge320.c` | The full 32-round design in C |
| `cross_check.py`, `sponge320_analysis.py`, `sponge320_attacks.py`, `sponge320_attacks.c`, `sponge320_breaks.c`, `sponge320_sat.py`, `sponge320_k3_attack.py`, `sponge320_dl_masks.c` | The designer's C cross-check, route searches and attack tests, including the K3 key recovery (need numpy, python-sat and gcc) |
| `SPEC.md` | The specification and the designer's analysis |

The challenge tools need only Python 3. SHA-256 of `challenge.json`: `4af545c1553888b0be078211070727f7f8c30d701604b133cbe19c129c246890`. It holds the hash of every dataset and of `sponge320.py`, and the dataset reader refuses a file that doesn't match.

## Check your work

```
python3 sponge320_challenge.py read-dataset data/K_R08_structured.bin 3   # first records of a dataset
python3 sponge320_challenge.py try-key K 8 KEY                             # MATCHES if KEY rebuilds the tier's records
python3 sponge320_challenge.py verify-cico 8 W0 W1 W2                      # SOLVED for a puzzle solution (words in hex)
python3 sponge320_challenge.py verify-key K 8 SALT KEY                     # once a key is revealed: checks its commitment
```

## Claim a target

Open an issue in this repository. Its time stamp decides who was first.

- **Key recovery:** the track, the tier and the key in hex.
- **Forgery:** a file with one attempt per line: nonce, header, ciphertext and tag in hex, with `-` for an empty field. Up to 2^20 lines a file; the organizer reports how many verify.
- **Permutation puzzle:** R and the three words.
- **Paper attack:** a link to the write-up and the code that checks its core step.

## Ask for encryptions

Open an issue naming the track and tier (say K8) and attach a file with one encryption per line: nonce, header and plaintext in hex, with `-` for an empty field. Up to 2^20 lines a file. Each nonce must be 16 bytes and new: one that a dataset or an earlier answer used is refused. The answer has one line per query: nonce, ciphertext and tag. Requests are run by hand, so allow a few days.

```
# K8 request: nonce, header, plaintext
000000000000000000000000000000a1 - 00000000000000000000000000000000
000000000000000000000000000000a2 c0ffee 48656c6c6f
```

## Rules

- **First valid claim takes the target.** Claims posted within 24 hours of it share the credit.
- **Paper attacks count** when their time, data and memory all stay below the generic cost (2^128 for K and F, 2^64 for P) and their code confirms the core step on fewer rounds. They are ranked by the bits they save.
- **Publish within a month.** Post the write-up and code publicly within a month of the claim, or the claim lapses.
- **Weak keys count, related keys don't.** A weak-key attack counts on paper, with the size of the class stated. Related-key attacks are out of scope.
- **Nonce reuse goes on a side list.** The request oracle never repeats a nonce. An attack that needs a repeated nonce is listed separately and takes no target.
- **Version 1.0 is frozen.** The targets are exactly what `sponge320.py` (SHA-256 `25de1b5bb38628936fd6719734a8417cc82f62601bf26ceb9f8986512d79bae6`) computes. Fixes wait until the challenge closes.
- **Credit, not cash.** There are no prizes. The organizer, and anyone who has seen the seed, can't claim.

## Every key is locked in

Each keyed tier's 16-byte key and 32-byte salt are derived from one secret 32-byte seed (`derive` in `sponge320_challenge.py`). Only commitments are public:

- tier: SHA-256("Sponge-320 v1.0 challenge" ‖ track letter ‖ R as one byte ‖ salt ‖ key), listed in `challenge.json`
- seed: SHA-256("Sponge-320 v1.0 challenge seed" ‖ seed) = `d4db9fb0fdff999563688b6629775145a5b41b56a6124b19f514b2cb4c397292`

When a target falls, its tier's key and salt are published. K3 has fallen to the designer's attack, so here are its salt and key, ready to check:

```
python3 sponge320_challenge.py verify-key K 3 bae000acac0cbc72d9fb1bf0d2a01445b36e9ddc1ddcec6e9734970b1d73dcb4 5a0209c761d7afa3307ac180c07e0e0b
```

At the close the seed is published too, so anyone can rebuild every key, salt and dataset with `generate` and check them against these commitments.

## Timeline

| When | What |
| --- | --- |
| When this repository goes public | The challenge opens with 17 open targets; K3 is already solved |
| 31 March 2027 | First round-up of claims and paper attacks |
| 31 December 2027 | The challenge closes; the seed and every remaining key and salt are published |

## Running the challenge (organizer)

The seed file is the only secret. Never publish it before the close, and keep a backup: without it, no request can be answered and no key revealed. Keep one served log per track and tier (`served/K8.jsonl`, `served/F8.jsonl`, ...): `answer` refuses nonces already in it, and `check-forgeries` ignores tuples that were served.

```
python3 sponge320_challenge.py answer SEED_FILE K 8 request.txt answer.txt served/K8.jsonl
python3 sponge320_challenge.py check-forgeries SEED_FILE 8 attempts.txt served/F8.jsonl
python3 sponge320_challenge.py check-key SEED_FILE K 8 KEY
python3 sponge320_challenge.py reveal SEED_FILE K 8
```

## Licence

CC0 1.0: code, data and documentation are in the public domain (see `LICENSE`).
