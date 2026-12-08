"""Miller-Rabin primality test and prime generation - HAND-WRITTEN.

No library prime generation is used anywhere in SecureExam. RSA and ElGamal
primes both come from generate_prime() below.
"""
import secrets

# Small primes for a fast trial-division sieve before Miller-Rabin.
_SMALL_PRIMES = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67,
    71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149,
]


def is_probable_prime(n, rounds=40):
    """Miller-Rabin probabilistic primality test.

    Write n-1 = 2^s * d with d odd. For each random base a, n is composite if
    a^d != 1 (mod n) and a^(2^r * d) != -1 (mod n) for every 0 <= r < s.
    A composite passes one round with probability at most 1/4, so after
    `rounds` rounds the error probability is at most 4^-rounds.
    """
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    # n - 1 = 2^s * d
    s = 0
    d = n - 1
    while d % 2 == 0:
        s += 1
        d //= 2
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2  # random base in [2, n-2]
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False  # definitely composite
    return True  # probably prime


def generate_prime(bits, rounds=40):
    """Generate a probable prime of exactly `bits` bits using Miller-Rabin."""
    if bits < 2:
        raise ValueError("bits must be >= 2")
    while True:
        # Random odd candidate with the top bit set (exact bit length).
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1))  # force top bit -> exact size
        candidate |= 1                  # force odd
        # Fast rejection: divisible by a small prime?
        if any(candidate % p == 0 for p in _SMALL_PRIMES if p < candidate):
            continue
        if is_probable_prime(candidate, rounds=rounds):
            return candidate
