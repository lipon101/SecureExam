"""Attacker module - HAND-WRITTEN trial-division factoring attack.

The attacker is given ONLY: the encrypted paper, the encrypted AES key
block(s), and the controller's public key (n, e). From those alone this
module tries to factor n; if it succeeds, phi(n) and d follow, the AES key
is recovered block by block, and the paper can be decrypted.
"""
import math
import time

from . import aes_wrap
from .rsa_core import mod_inverse


def trial_division_factor(n, time_limit=60.0, progress=None):
    """Try to factor n by trial division with odd divisors up to sqrt(n).

    Returns a dict: factored (bool), p, q, divisions tried, elapsed seconds,
    stopped_by (\"found\" | \"timeout\" | \"exhausted\").
    """
    start = time.perf_counter()
    if n % 2 == 0:
        return {"factored": True, "p": 2, "q": n // 2, "divisions": 1,
                "elapsed": time.perf_counter() - start, "stopped_by": "found"}
    limit = math.isqrt(n)
    divisions = 0
    d = 3
    while d <= limit:
        divisions += 1
        if n % d == 0:
            return {"factored": True, "p": d, "q": n // d,
                    "divisions": divisions,
                    "elapsed": time.perf_counter() - start,
                    "stopped_by": "found"}
        d += 2
        if divisions % 200000 == 0:
            elapsed = time.perf_counter() - start
            if progress:
                progress(divisions, elapsed)
            if elapsed >= time_limit:
                return {"factored": False, "p": None, "q": None,
                        "divisions": divisions, "elapsed": elapsed,
                        "stopped_by": "timeout"}
    return {"factored": False, "p": None, "q": None, "divisions": divisions,
            "elapsed": time.perf_counter() - start, "stopped_by": "exhausted"}


def attack_paper(n, e, enc_key_blocks, block_size, enc_paper, iv,
                 time_limit=60.0):
    """Full attack on one intercepted paper. Returns a result dict with every
    step value the Attacker screen displays."""
    result = {"n_bits": n.bit_length(), "e": e}
    fac = trial_division_factor(n, time_limit=time_limit)
    result.update({
        "factored": fac["factored"],
        "divisions": fac["divisions"],
        "factor_elapsed": fac["elapsed"],
        "stopped_by": fac["stopped_by"],
        "sqrt_n_estimate": f"about 2^{n.bit_length() // 2} divisions "
                           f"(sqrt(n) for a {n.bit_length()}-bit modulus)",
    })
    if not fac["factored"]:
        return result
    p, q = fac["p"], fac["q"]
    phi = (p - 1) * (q - 1)
    d = mod_inverse(e, phi)
    # Decrypt each AES-key block with the recovered private exponent d.
    key_len = 16
    out = bytearray()
    last = len(enc_key_blocks) - 1
    for idx, c in enumerate(enc_key_blocks):
        m = pow(c, d, n)
        size = block_size if idx < last else key_len - block_size * last
        out.extend(m.to_bytes(size, "big"))
    aes_key = bytes(out)
    paper = aes_wrap.decrypt(enc_paper, aes_key, iv)
    result.update({
        "p": p, "q": q, "phi": phi, "d": d,
        "aes_key_hex": aes_key.hex(),
        "recovered_paper": paper.decode("utf-8", errors="replace"),
    })
    return result
