"""CodeQL vs pqc-ast duel fixture: indirect weak crypto.

Every weak algorithm below is named only through a constructed string
(byte codes decoded at runtime) or hidden behind wrappers, so a scanner
that only matches literal identifiers / string literals sees nothing.
This file is a deliberately vulnerable showcase fixture — do not copy
these patterns into real code.
"""

import hashlib
import importlib


def _name(codes):
    """Decode an algorithm name from byte codes, e.g. [115, 104, 97, 49]."""
    return bytes(codes).decode()


def _digest_with(algo, data):
    return hashlib.new(algo, data).hexdigest()


def checksum(data):
    # SHA-1, named only as byte codes: 115 104 97 49 == "sha1".
    algo = _name([115, 104, 97, 49])
    return _digest_with(algo, data)


def legacy_fingerprint(data):
    # MD5 via getattr: 109 100 53 == "md5". No literal "md5" anywhere.
    fn = getattr(hashlib, _name([109, 100, 53]))
    return fn(data).hexdigest()


def _load_keygen():
    # RSA module loaded by constructed name: 114 115 97 == "rsa".
    mod = importlib.import_module(
        "cryptography.hazmat.primitives.asymmetric." + _name([114, 115, 97])
    )
    return mod.generate_private_key


def make_signing_key():
    # RSA-1024 (512 * 2) behind two wrappers: _load_keygen + this one.
    generate = _load_keygen()
    return generate(public_exponent=65537, key_size=512 * 2)
