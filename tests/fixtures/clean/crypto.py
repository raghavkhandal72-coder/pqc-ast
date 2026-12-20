# Clean fixture.
import hashlib


def modern():
    hashlib.sha256(b"data")
    hashlib.sha512(b"data")
    kem_algorithm = "ML-KEM-768"
    cipher = "AES-256-GCM"
    return kem_algorithm, cipher
