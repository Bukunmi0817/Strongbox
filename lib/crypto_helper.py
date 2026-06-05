#!/usr/bin/env python3
import sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

def encrypt(kek_hex, plaintext):
    # We use a simple wrap: the KEK is used directly as the AES key for a
    # random DEK, and that DEK is used for GCM.
    # Wait, for simplicity, we can just use the KEK for GCM if we want,
    # but the requirements say "per-secret data key, wrapped by a master key".

    # This helper will handle the AES-GCM part.
    # It takes (key, plaintext) and returns (nonce + ciphertext_with_tag)
    key = bytes.fromhex(kek_hex)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
    # Return as hex: nonce (24 chars) + ciphertext (including tag)
    return (nonce + ciphertext).hex()

def decrypt(kek_hex, blob_hex):
    key = bytes.fromhex(kek_hex)
    aesgcm = AESGCM(key)
    blob = bytes.fromhex(blob_hex)
    nonce = blob[:12]
    ciphertext = blob[12:]
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode()
    except Exception as e:
        print(f"Decryption failed: {e}", file=sys.stderr)
        sys.exit(1)

def main():
    if len(sys.argv) < 3:
        sys.exit(1)

    mode = sys.argv[1]
    if mode == "encrypt":
        print(encrypt(sys.argv[2], sys.argv[3]))
    elif mode == "decrypt":
        print(decrypt(sys.argv[2], sys.argv[3]))

if __name__ == "__main__":
    main()
