"""
Encrypt / Decrypt result files using AES-256-GCM.

Usage:
    python encrypt_results.py encrypt --key KEY --input results.csv --output results.enc
    python encrypt_results.py decrypt --key KEY --input results.enc --output results.csv
"""

import argparse
import hashlib
import os
import sys


def _derive_key(password: str) -> bytes:
    salt = b"test-scan-data-v1"
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)


def encrypt_file(input_path: str, output_path: str, password: str):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        sys.exit("Missing dependency: pip install cryptography")

    key = _derive_key(password)
    nonce = os.urandom(12)

    with open(input_path, "rb") as f:
        plaintext = f.read()

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    with open(output_path, "wb") as f:
        f.write(b"ENCDATA1")
        f.write(nonce)
        f.write(ciphertext)

    print(f"Encrypted: {input_path} -> {output_path} ({len(ciphertext)} bytes)")


def decrypt_file(input_path: str, output_path: str, password: str):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        sys.exit("Missing dependency: pip install cryptography")

    key = _derive_key(password)

    with open(input_path, "rb") as f:
        magic = f.read(8)
        if magic != b"ENCDATA1":
            sys.exit("Invalid encrypted file format")
        nonce = f.read(12)
        ciphertext = f.read()

    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    except Exception:
        sys.exit("Decryption failed - wrong key or corrupted file")

    with open(output_path, "wb") as f:
        f.write(plaintext)

    print(f"Decrypted: {input_path} -> {output_path} ({len(plaintext)} bytes)")


def main():
    parser = argparse.ArgumentParser(description="Encrypt/decrypt result files")
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt")
    enc.add_argument("--key", required=True)
    enc.add_argument("--input", required=True)
    enc.add_argument("--output", required=True)

    dec = sub.add_parser("decrypt")
    dec.add_argument("--key", required=True)
    dec.add_argument("--input", required=True)
    dec.add_argument("--output", required=True)

    args = parser.parse_args()
    if args.command == "encrypt":
        encrypt_file(args.input, args.output, args.key)
    elif args.command == "decrypt":
        decrypt_file(args.input, args.output, args.key)


if __name__ == "__main__":
    main()
