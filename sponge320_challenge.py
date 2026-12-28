"""
Sponge-320 v1.0 reduced-round cryptanalysis challenge: generator, request oracle, claim
checks and public verifiers. Learning project: Sponge-320 has had no outside review; do
not protect real data with it.

Tracks, for R of the 32 rounds:
    K   key recovery: initialization uses P_R; data processing and finalization keep 32 rounds
    F   forgery: finalization uses P_R; initialization and data processing keep 32 rounds
    P   keyless: find w0, w1, w2 so that P_R(w0, w1, w2, C3, C4) ends with w0 = 0
Tiers: R = 3, 4, 6, 8, 12 and 16.

Anyone:
    python3 sponge320_challenge.py try-key TRACK R KEY               does a key rebuild the tier's datasets?
    python3 sponge320_challenge.py verify-cico R W0 W1 W2          words in hex
    python3 sponge320_challenge.py verify-key TRACK R SALT KEY       once a key is revealed
    python3 sponge320_challenge.py read-dataset FILE [COUNT]         records as hex
Organizer only (needs the secret seed file, which must never be published):
    python3 sponge320_challenge.py new-seed SEED_FILE
    python3 sponge320_challenge.py generate SEED_FILE OUT_FOLDER
    python3 sponge320_challenge.py answer SEED_FILE TRACK R REQUESTS RESPONSES SERVED_LOG
    python3 sponge320_challenge.py check-key SEED_FILE TRACK R KEY
    python3 sponge320_challenge.py check-forgeries SEED_FILE R ATTEMPTS SERVED_LOG
    python3 sponge320_challenge.py reveal SEED_FILE TRACK R

A request file has one encryption query per line: nonce, header and plaintext in hex, with
"-" for an empty field. A forgery file has one attempt per line: nonce, header, ciphertext
and tag in hex. Needs sponge320.py beside it.
"""

import argparse
import hashlib
import importlib.util
import json
import secrets
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("sponge320", HERE / "sponge320.py")
sponge320 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sponge320)

VERSION = b"Sponge-320 v1.0 challenge"
TIERS = (3, 4, 6, 8, 12, 16)
KEYED_TRACKS = ("K", "F")
STRUCTURED_RECORDS = 1 << 16          # Track K: every value of the lowest 16 bits of N1
RANDOM_RECORDS = 4096                 # known-plaintext records per keyed track and tier
REQUEST_LIMIT = 1 << 20               # queries or forgery attempts per file
_cico = hashlib.sha256(b"Sponge-320 v1.0 CICO").digest()
CICO_C3, CICO_C4 = int.from_bytes(_cico[:8], "big"), int.from_bytes(_cico[8:16], "big")


# ---------------------------------------------------------------- keys, salts, commitments

def variant(track, rounds):
    """The (initialization, data, finalization) rounds of a keyed track's tier."""
    full = sponge320.NUM_ROUNDS
    return {"K": (rounds, full, full), "F": (full, full, rounds)}[track]


def tier_label(track, rounds):
    return track.encode() + bytes([rounds])


def derive(seed, label, track, rounds, length):
    return hashlib.sha256(VERSION + b" " + label + seed + tier_label(track, rounds)).digest()[:length]


def tier_key(seed, track, rounds):
    return derive(seed, b"key", track, rounds, 16)


def tier_salt(seed, track, rounds):
    return derive(seed, b"salt", track, rounds, 32)


def commitment(track, rounds, salt, key):
    """SHA-256 of the version string, the track letter, the round count (one byte), salt and key."""
    return hashlib.sha256(VERSION + tier_label(track, rounds) + salt + key).hexdigest()


def seed_commitment(seed):
    return hashlib.sha256(VERSION + b" seed" + seed).hexdigest()


def read_seed(path):
    seed = bytes.fromhex(Path(path).read_text().strip())
    if len(seed) != 32:
        raise SystemExit("the seed file must hold 32 bytes in hex")
    return seed


# ---------------------------------------------------------------- public inputs and datasets

def public_bytes(label, track, rounds, index, length):
    """Inputs anyone can recompute: the nonces and plaintexts behind the datasets."""
    data = hashlib.sha256(VERSION + b" input " + label + tier_label(track, rounds) + index.to_bytes(4, "big"))
    return data.digest()[:length]


def structured_nonce_prefix(rounds):
    """Track K's structured nonces share their first 14 bytes; the last two count 0 to 65535."""
    return public_bytes(b"structured nonce", "K", rounds, 0, 14)


def random_inputs(track, rounds):
    for index in range(RANDOM_RECORDS):
        yield public_bytes(b"nonce", track, rounds, index, 16), public_bytes(b"plaintext", track, rounds, index, 16)


def dataset_nonces(track, rounds):
    """Every nonce a tier's datasets used, so the oracle never serves one again."""
    used = {nonce for nonce, _ in random_inputs(track, rounds)}
    if track == "K":
        prefix = structured_nonce_prefix(rounds)
        used.update(prefix + index.to_bytes(2, "big") for index in range(STRUCTURED_RECORDS))
    return used


def file_sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def generate(seed, out_folder):
    out = Path(out_folder)
    data_folder = out / "data"
    data_folder.mkdir(parents=True, exist_ok=True)
    manifest = dict(
        version="Sponge-320 v1.0",
        reference_code_sha256=file_sha256(HERE / "sponge320.py"),
        tiers=list(TIERS),
        tracks={"K": "key recovery; initialization uses P_R, data processing and finalization keep 32 rounds",
                "F": "forgery; finalization uses P_R, initialization and data processing keep 32 rounds",
                "P": "keyless; find w0, w1, w2 so that P_R(w0, w1, w2, C3, C4) ends with w0 = 0"},
        cico=dict(C3=f"{CICO_C3:016x}", C4=f"{CICO_C4:016x}",
                  derivation="first 16 bytes of SHA-256('Sponge-320 v1.0 CICO'), big-endian"),
        seed_commitment=seed_commitment(seed),
        commitment_formula="SHA-256('Sponge-320 v1.0 challenge' || track letter || one byte R || salt || key)",
        commitments={}, datasets=[], test_vectors=[])
    for track in KEYED_TRACKS:
        for rounds in TIERS:
            key, salt = tier_key(seed, track, rounds), tier_salt(seed, track, rounds)
            manifest["commitments"][f"{track}{rounds}"] = commitment(track, rounds, salt, key)
            triple = variant(track, rounds)
            if track == "K":
                prefix = structured_nonce_prefix(rounds)
                path = data_folder / f"K_R{rounds:02d}_structured.bin"
                with open(path, "wb") as handle:
                    for index in range(STRUCTURED_RECORDS):
                        ciphertext, tag = sponge320.encrypt(key, prefix + index.to_bytes(2, "big"), b"",
                                                            bytes(8), triple)
                        handle.write(ciphertext + tag)
                manifest["datasets"].append(dict(
                    file=f"data/{path.name}", track=track, rounds=rounds, records=STRUCTURED_RECORDS,
                    record_bytes=24, sha256=file_sha256(path),
                    layout="ciphertext (8 bytes) then tag (16 bytes); header empty; plaintext 8 zero bytes; "
                           "record i used nonce = nonce_prefix || i as 2 big-endian bytes",
                    nonce_prefix=prefix.hex()))
            path = data_folder / f"{track}_R{rounds:02d}_random.bin"
            with open(path, "wb") as handle:
                for nonce, plaintext in random_inputs(track, rounds):
                    ciphertext, tag = sponge320.encrypt(key, nonce, b"", plaintext, triple)
                    handle.write(nonce + plaintext + ciphertext + tag)
            manifest["datasets"].append(dict(
                file=f"data/{path.name}", track=track, rounds=rounds, records=RANDOM_RECORDS, record_bytes=64,
                sha256=file_sha256(path),
                layout="nonce (16 bytes), plaintext (16), ciphertext (16), tag (16); header empty"))
    vector_key, vector_nonce = bytes(range(16)), bytes(range(16, 32))
    for track in KEYED_TRACKS:
        for rounds in TIERS:
            ciphertext, tag = sponge320.encrypt(vector_key, vector_nonce, b"", bytes(8), variant(track, rounds))
            manifest["test_vectors"].append(dict(
                track=track, rounds=rounds, variant=list(variant(track, rounds)),
                iv=f"{sponge320.initial_value(variant(track, rounds)):016x}", key=vector_key.hex(),
                nonce=vector_nonce.hex(), header="", plaintext=bytes(8).hex(), ciphertext=ciphertext.hex(),
                tag=tag.hex()))
    for rounds in TIERS:
        output = sponge320.permute([0, 1, 2, 3, 4], rounds)
        manifest["test_vectors"].append(dict(track="P", rounds=rounds, input=["0" * 15 + str(i) for i in range(5)],
                                             output=[f"{w:016x}" for w in output]))
    (out / "challenge.json").write_text(json.dumps(manifest, indent=1) + "\n")
    return manifest


# ---------------------------------------------------------------- the request oracle and claim checks

def parse_hex(field):
    return b"" if field == "-" else bytes.fromhex(field)


def load_served(path):
    served = {}
    if Path(path).exists():
        for line in Path(path).read_text().splitlines():
            if line.strip():
                entry = json.loads(line)
                served[bytes.fromhex(entry["nonce"])] = (entry["header"], entry["ciphertext"])
    return served


def read_lines(path):
    lines = [line.split() for line in Path(path).read_text().splitlines()
             if line.strip() and not line.lstrip().startswith("#")]
    if len(lines) > REQUEST_LIMIT:
        raise SystemExit(f"at most {REQUEST_LIMIT} lines per file")
    return lines


def answer(seed, track, rounds, requests_path, responses_path, served_log_path):
    """Encrypt each requested (nonce, header, plaintext) under the tier's secret key, refusing
    any nonce that the datasets or an earlier answer already used."""
    key, triple = tier_key(seed, track, rounds), variant(track, rounds)
    served = load_served(served_log_path)
    used = dataset_nonces(track, rounds) | set(served)
    responses, new_entries, refused = [], [], 0
    for fields in read_lines(requests_path):
        if len(fields) != 3:
            raise SystemExit("each request line needs nonce, header and plaintext")
        nonce, header, plaintext = (parse_hex(field) for field in fields)
        if len(nonce) != 16 or nonce in used:
            responses.append(f"{fields[0]} refused: nonce already used or not 16 bytes")
            refused += 1
            continue
        used.add(nonce)
        ciphertext, tag = sponge320.encrypt(key, nonce, header, plaintext, triple)
        responses.append(f"{nonce.hex()} {ciphertext.hex() or '-'} {tag.hex()}")
        new_entries.append(json.dumps(dict(nonce=nonce.hex(), header=header.hex(), ciphertext=ciphertext.hex())))
    Path(responses_path).write_text("\n".join(responses) + "\n")
    Path(served_log_path).parent.mkdir(parents=True, exist_ok=True)
    with open(served_log_path, "a") as log:
        for entry in new_entries:
            log.write(entry + "\n")
    print(f"answered {len(new_entries)} queries for track {track}, {rounds} rounds; refused {refused}")


def check_forgeries(seed, rounds, attempts_path, served_log_path):
    """Track F: which attempts verify under the tier's key without being a tuple we produced."""
    key, triple = tier_key(seed, "F", rounds), variant("F", rounds)
    produced = {(nonce, header, ciphertext) for nonce, (header, ciphertext) in load_served(served_log_path).items()}
    for nonce, plaintext in random_inputs("F", rounds):
        ciphertext, _ = sponge320.encrypt(key, nonce, b"", plaintext, triple)
        produced.add((nonce, "", ciphertext.hex()))
    forgeries = []
    for fields in read_lines(attempts_path):
        if len(fields) != 4:
            raise SystemExit("each attempt line needs nonce, header, ciphertext and tag")
        nonce, header, ciphertext, tag = (parse_hex(field) for field in fields)
        if (nonce, header.hex(), ciphertext.hex()) in produced or len(nonce) != 16 or len(tag) != 16:
            continue
        try:
            sponge320.decrypt(key, nonce, header, ciphertext, tag, triple)
        except ValueError:
            continue
        forgeries.append(" ".join(fields))
    print(f"{len(forgeries)} valid forgeries")
    for line in forgeries[:5]:
        print("  " + line)


# ---------------------------------------------------------------- public checks

def verify_cico(rounds, words):
    output = sponge320.permute([words[0], words[1], words[2], CICO_C3, CICO_C4], rounds)
    return output[0] == 0, output


def load_manifest():
    path = HERE / "challenge.json"
    if not path.exists():
        raise SystemExit("challenge.json must sit beside this script")
    return json.loads(path.read_text())


def read_dataset(path, count):
    manifest = load_manifest()
    name = "data/" + Path(path).name
    entry = next((d for d in manifest["datasets"] if d["file"] == name), None)
    if entry is None:
        raise SystemExit("not one of the challenge's datasets")
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != entry["sha256"]:
        raise SystemExit("this file's SHA-256 does not match challenge.json")
    size = entry["record_bytes"]
    for index in range(min(count, entry["records"])):
        record = data[index * size:(index + 1) * size]
        if size == 24:
            nonce = bytes.fromhex(entry["nonce_prefix"]) + index.to_bytes(2, "big")
            print(f"nonce {nonce.hex()} ciphertext {record[:8].hex()} tag {record[8:].hex()}")
        else:
            print(f"nonce {record[:16].hex()} plaintext {record[16:32].hex()} "
                  f"ciphertext {record[32:48].hex()} tag {record[48:].hex()}")


def try_key(track, rounds, key, per_file=64):
    """Re-encrypt the first records of each of a tier's datasets under KEY; return (checked, matched)."""
    triple = variant(track, rounds)
    checked = matched = 0
    for entry in load_manifest()["datasets"]:
        path = HERE / entry["file"]
        if entry["track"] != track or entry["rounds"] != rounds or not path.exists():
            continue
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise SystemExit(f"{entry['file']}: SHA-256 does not match challenge.json")
        size = entry["record_bytes"]
        for index in range(min(per_file, entry["records"])):
            record = data[index * size:(index + 1) * size]
            if size == 24:
                nonce = bytes.fromhex(entry["nonce_prefix"]) + index.to_bytes(2, "big")
                plaintext, expected = bytes(8), record
            else:
                nonce, plaintext, expected = record[:16], record[16:32], record[32:]
            ciphertext, tag = sponge320.encrypt(key, nonce, b"", plaintext, triple)
            checked += 1
            matched += ciphertext + tag == expected
    if checked == 0:
        raise SystemExit("none of that tier's dataset files sit in data/ beside this script")
    return checked, matched


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, arguments in (
            ("try-key", ["track", "rounds", "key"]),
            ("verify-cico", ["rounds", "w0", "w1", "w2"]), ("verify-key", ["track", "rounds", "salt", "key"]),
            ("read-dataset", ["file", "count"]), ("new-seed", ["seed_file"]),
            ("generate", ["seed_file", "out_folder"]),
            ("answer", ["seed_file", "track", "rounds", "requests", "responses", "served_log"]),
            ("check-key", ["seed_file", "track", "rounds", "key"]),
            ("check-forgeries", ["seed_file", "rounds", "attempts", "served_log"]),
            ("reveal", ["seed_file", "track", "rounds"])):
        command = commands.add_parser(name)
        for argument in arguments:
            command.add_argument(argument, nargs="?" if argument == "count" else None)
    args = parser.parse_args()
    if getattr(args, "rounds", None) is not None:
        args.rounds = int(args.rounds)
        if args.rounds not in TIERS:
            raise SystemExit(f"rounds must be one of {TIERS}")
    if getattr(args, "track", None) is not None and args.track not in KEYED_TRACKS:
        raise SystemExit("track must be K or F")

    if args.command == "try-key":
        key = bytes.fromhex(args.key)
        if len(key) != 16:
            raise SystemExit("the key must be 16 bytes in hex")
        checked, matched = try_key(args.track, args.rounds, key)
        print("MATCHES:" if matched == checked else "does NOT match:",
              f"the key rebuilds {matched} of {checked} records checked")
    elif args.command == "verify-cico":
        solved, output = verify_cico(args.rounds, [int(w, 16) for w in (args.w0, args.w1, args.w2)])
        print("SOLVED" if solved else "not solved", "- output words:", " ".join(f"{w:016x}" for w in output))
    elif args.command == "verify-key":
        published = load_manifest()["commitments"][f"{args.track}{args.rounds}"]
        computed = commitment(args.track, args.rounds, bytes.fromhex(args.salt), bytes.fromhex(args.key))
        print("MATCHES the published commitment" if computed == published else "does NOT match", computed)
    elif args.command == "read-dataset":
        read_dataset(args.file, int(args.count or 5))
    elif args.command == "new-seed":
        if Path(args.seed_file).exists():
            raise SystemExit("that seed file already exists; refusing to overwrite it")
        Path(args.seed_file).write_text(secrets.token_bytes(32).hex() + "\n")
        print(f"wrote a new secret seed to {args.seed_file}; keep it private")
    elif args.command == "generate":
        manifest = generate(read_seed(args.seed_file), args.out_folder)
        print(f"wrote challenge.json and {len(manifest['datasets'])} datasets to {args.out_folder}")
    elif args.command == "answer":
        answer(read_seed(args.seed_file), args.track, args.rounds, args.requests, args.responses, args.served_log)
    elif args.command == "check-key":
        seed = read_seed(args.seed_file)
        right = bytes.fromhex(args.key) == tier_key(seed, args.track, args.rounds)
        print("CORRECT key for" if right else "wrong key for", f"track {args.track}, {args.rounds} rounds")
    elif args.command == "check-forgeries":
        check_forgeries(read_seed(args.seed_file), args.rounds, args.attempts, args.served_log)
    elif args.command == "reveal":
        seed = read_seed(args.seed_file)
        key, salt = tier_key(seed, args.track, args.rounds), tier_salt(seed, args.track, args.rounds)
        print(f"track {args.track}, {args.rounds} rounds: key {key.hex()} salt {salt.hex()} "
              f"commitment {commitment(args.track, args.rounds, salt, key)}")


if __name__ == "__main__":
    main()
