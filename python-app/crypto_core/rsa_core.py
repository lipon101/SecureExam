"""RSA - HAND-WRITTEN: key generation, encryption, plain decryption and
CRT decryption. Primes come from our own Miller-Rabin generator.
"""
import math

from .miller_rabin import generate_prime


def extended_gcd(a, b):
    """Extended Euclidean Algorithm: returns (g, x, y) with a*x + b*y = g."""
    if b == 0:
        return a, 1, 0
    g, x1, y1 = extended_gcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def mod_inverse(a, m):
    """Modular inverse of a modulo m via the Extended Euclidean Algorithm."""
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError("no modular inverse exists")
    return x % m


def generate_keypair(bits=2048, e=65537, prime_bits=None):
    """Generate an RSA key pair.

    bits: size of the modulus n (two primes of bits/2 each).
    prime_bits: override the prime size (used for the weak 24-bit test key).
    Returns (public_key, private_key) dicts; the private key also carries the
    CRT parameters dp, dq and qInv.
    """
    if prime_bits is None:
        prime_bits = bits // 2
    while True:
        p = generate_prime(prime_bits)
        q = generate_prime(prime_bits)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) != 1:
            continue
        n = p * q
        d = mod_inverse(e, phi)
        public = {"n": n, "e": e}
        private = {
            "n": n, "e": e, "d": d, "p": p, "q": q,
            # CRT parameters, precomputed once at key generation
            "dp": d % (p - 1),
            "dq": d % (q - 1),
            "qInv": mod_inverse(q, p),
        }
        return public, private


def encrypt_int(m, public_key):
    """RSA encryption of one integer m < n: c = m^e mod n."""
    n, e = public_key["n"], public_key["e"]
    if not 0 <= m < n:
        raise ValueError("message integer must be in [0, n)")
    return pow(m, e, n)


def decrypt_int(c, private_key):
    """Plain RSA decryption: m = c^d mod n."""
    return pow(c, private_key["d"], private_key["n"])


def decrypt_int_crt(c, private_key):
    """RSA decryption using the Chinese Remainder Theorem (about 4x faster).

    m1 = c^dp mod p ; m2 = c^dq mod q ; h = qInv*(m1-m2) mod p ; m = m2 + h*q
    """
    p, q = private_key["p"], private_key["q"]
    dp, dq, q_inv = private_key["dp"], private_key["dq"], private_key["qInv"]
    m1 = pow(c, dp, p)
    m2 = pow(c, dq, q)
    h = (q_inv * (m1 - m2)) % p
    return m2 + h * q


# ---------------------------------------------------------------------------
# AES-key wrapping with generic block splitting.
# The 16-byte AES key becomes a byte string; it is cut into blocks whose
# integer value is always < n. For a 2048-bit n that is a single block;
# for the weak ~48-bit test n the caller forces 4-byte blocks.
# ---------------------------------------------------------------------------

def block_size_for(n, key_len=16):
    """Largest safe block size in bytes for modulus n (value must stay < n)."""
    max_bytes = (n.bit_length() - 1) // 8
    return max(1, min(key_len, max_bytes))


def wrap_key(key_bytes, public_key, block_size=None):
    """Encrypt key_bytes with RSA, block by block. Returns a list of ints."""
    n = public_key["n"]
    if block_size is None:
        block_size = block_size_for(n, len(key_bytes))
    blocks = []
    for i in range(0, len(key_bytes), block_size):
        chunk = key_bytes[i:i + block_size]
        m = int.from_bytes(chunk, "big")
        # A chunk with leading zero bytes could still be >= n only if the
        # block size was chosen too large; block_size_for prevents that.
        blocks.append(encrypt_int(m, public_key))
    return blocks


def unwrap_key(blocks, private_key, key_len=16, block_size=None, use_crt=True):
    """Decrypt the blocks (CRT by default) and re-join them into the key."""
    if block_size is None:
        block_size = block_size_for(private_key["n"], key_len)
    out = bytearray()
    last = len(blocks) - 1
    for idx, c in enumerate(blocks):
        m = decrypt_int_crt(c, private_key) if use_crt else decrypt_int(c, private_key)
        size = block_size if idx < last else key_len - block_size * last
        out.extend(m.to_bytes(size, "big"))
    return bytes(out)
