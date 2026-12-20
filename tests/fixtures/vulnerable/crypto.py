# Intentionally vulnerable fixture.
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, ec


def legacy():
    rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec.generate_private_key(ec.SECP256R1())
    hashlib.sha1(b"data")
    hashlib.md5(b"data")
    signature_algorithm = "ECDSA"
    return signature_algorithm
