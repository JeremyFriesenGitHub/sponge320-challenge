"""
Cross-checks the C implementation (sponge320.c) against the Python reference (sponge320.py).

Builds sponge320.c as a shared library, then encrypts and decrypts the same inputs with
both: every header length from 0 to 24 bytes with every message length from 0 to 40
bytes, plus 300 random longer inputs. Ciphertexts and tags must match byte for byte,
the C version must decrypt back to the plaintext, and it must refuse a changed tag and
wipe its output.

Run: python3 cross_check.py      (needs gcc)
"""

import ctypes
import random
import subprocess
import tempfile
from pathlib import Path

import sponge320

HERE = Path(__file__).resolve().parent


def load_c_library(build_folder):
    library_path = Path(build_folder) / "libsponge320.so"
    subprocess.run(["gcc", "-O2", "-shared", "-fPIC", "-o", str(library_path), str(HERE / "sponge320.c")], check=True)
    library = ctypes.CDLL(str(library_path))
    data_in, size, data_out = ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_ubyte)
    library.sponge320_encrypt.argtypes = [data_in, data_in, data_in, size, data_in, size, data_out, data_out]
    library.sponge320_encrypt.restype = None
    library.sponge320_decrypt.argtypes = [data_in, data_in, data_in, size, data_in, size, data_out, data_in]
    library.sponge320_decrypt.restype = ctypes.c_int
    return library


def c_encrypt(library, key, nonce, header, plaintext):
    ciphertext = (ctypes.c_ubyte * max(1, len(plaintext)))()
    tag = (ctypes.c_ubyte * 16)()
    library.sponge320_encrypt(key, nonce, header, len(header), plaintext, len(plaintext), ciphertext, tag)
    return bytes(ciphertext)[:len(plaintext)], bytes(tag)


def c_decrypt(library, key, nonce, header, ciphertext, tag):
    length = max(1, len(ciphertext))
    plaintext = (ctypes.c_ubyte * length)(*([0xAA] * length))      # filled, to see whether it is wiped
    status = library.sponge320_decrypt(key, nonce, header, len(header), ciphertext, len(ciphertext), plaintext, tag)
    return status, bytes(plaintext)[:len(ciphertext)]


def main():
    rng = random.Random(320)
    cases = [(header_length, message_length) for header_length in range(25) for message_length in range(41)]
    cases += [(rng.randrange(0, 300), rng.randrange(0, 1000)) for _ in range(300)]
    with tempfile.TemporaryDirectory() as build_folder:
        library = load_c_library(build_folder)
        for header_length, message_length in cases:
            key, nonce = rng.randbytes(16), rng.randbytes(16)
            header, plaintext = rng.randbytes(header_length), rng.randbytes(message_length)
            ciphertext, tag = sponge320.encrypt(key, nonce, header, plaintext)
            assert c_encrypt(library, key, nonce, header, plaintext) == (ciphertext, tag), \
                f"C and Python differ: header {header_length} bytes, message {message_length} bytes"
            assert c_decrypt(library, key, nonce, header, ciphertext, tag) == (0, plaintext)
            changed_tag = bytes([tag[0] ^ 1]) + tag[1:]
            status, output = c_decrypt(library, key, nonce, header, ciphertext, changed_tag)
            assert status == -1 and output == bytes(len(ciphertext)), "a changed tag was accepted or not wiped"
    print(f"C and Python agree on all {len(cases)} inputs (ciphertext and tag); "
          f"C decrypts each one and refuses and wipes each changed tag")


if __name__ == "__main__":
    main()
