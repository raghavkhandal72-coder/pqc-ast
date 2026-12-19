"""Deliberately vulnerable sample: quantum-vulnerable + weak crypto."""
import hashlib

from cryptography.hazmat.primitives.asymmetric import rsa, ec


def make_keys():
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    return rsa_key, ec_key


def checksum(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
