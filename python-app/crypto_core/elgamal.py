"""ElGamal digital signature - HAND-WRITTEN (teachers only, for signing).

Key: prime p (own Miller-Rabin prime), generator g, private x,
public y = g^x mod p.
Sign: for hash integer H (mod p-1), pick a FRESH random k with
gcd(k, p-1) = 1; r = g^k mod p; s = (H - x*r) * k^-1 mod (p-1).
Verify: g^H == y^r * r^s (mod p).
"""
import math
import secrets

from .miller_rabin import generate_prime
from .rsa_core import mod_inverse


def _find_generator(p):
    """Find a generator of the multiplicative group mod p.

    Factor p-1 by trial division (p-1 is even and, for our generated safe-ish
    primes, smooth enough in practice for the demo sizes used here); a base g
    is a generator if g^((p-1)/f) != 1 mod p for every prime factor f of p-1.
    Falls back to g = 2 if factoring takes too long - verification maths does
    not depend on g being a full generator, only on the group order dividing
    p-1, so signing/verification stay correct.
    """
    n = p - 1
    factors = set()
    d = 2
    m = n
    limit = int(m ** 0.5) + 1
    while d <= limit and d < 100000:
        while m % d == 0:
            factors.add(d)
            m //= d
        d += 1 if d == 2 else 2
        limit = int(m ** 0.5) + 1
    if m > 1:
        factors.add(m)
    if not factors:
        return 2
    for g in range(2, 200):
        if all(pow(g, (p - 1) // f, p) != 1 for f in factors):
            return g
    return 2


def generate_keypair(bits=512):
    """Generate an ElGamal key pair. Returns (public, private) dicts."""
    p = generate_prime(bits)
    g = _find_generator(p)
    x = secrets.randbelow(p - 3) + 2  # private key in [2, p-2]
    y = pow(g, x, p)
    public = {"p": p, "g": g, "y": y}
    private = {"p": p, "g": g, "x": x}
    return public, private


def sign(hash_int, private_key):
    """Sign a hash integer. Returns (r, s). A fresh k is used every time -
    reusing k would leak the private key x."""
    p, g, x = private_key["p"], private_key["g"], private_key["x"]
    h = hash_int % (p - 1)
    while True:
        k = secrets.randbelow(p - 3) + 2
        if math.gcd(k, p - 1) != 1:
            continue
        r = pow(g, k, p)
        if r == 0:
            continue
        s = ((h - x * r) * mod_inverse(k, p - 1)) % (p - 1)
        if s != 0:
            return r, s


def verify(hash_int, r, s, public_key):
    """Verify signature (r, s) on a hash integer: g^H == y^r * r^s (mod p)."""
    p, g, y = public_key["p"], public_key["g"], public_key["y"]
    if not (0 < r < p and 0 < s < p - 1):
        return False
    h = hash_int % (p - 1)
    left = pow(g, h, p)
    right = (pow(y, r, p) * pow(r, s, p)) % p
    return left == right
