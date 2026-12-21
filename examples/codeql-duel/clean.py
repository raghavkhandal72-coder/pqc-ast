"""Clean control for the duel fixture.

Same construction tricks as app.py, but the folded names are strong
algorithms / harmless strings. A correct scanner reports no weak or
quantum-vulnerable finding here (a SHA-256 "strong" inventory finding
is fine and expected).
"""

import hashlib


def _name(codes):
    return bytes(codes).decode()


def checksum(data):
    # SHA-256 via byte codes: 115 104 97 50 53 54 == "sha256".
    algo = _name([115, 104, 97, 50, 53, 54])
    return hashlib.new(algo, data).hexdigest()


def greeting():
    # Harmless constructed string: "hello".
    return _name([104, 101, 108, 108, 111])


def buffer_size():
    # Arithmetic that is not a key size.
    return 512 * 2
