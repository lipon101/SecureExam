"""Self-checks for the hand-written crypto core. Run: venv/bin/python -m tests.test_crypto"""
import hashlib
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from crypto_core import aes_wrap, elgamal, miller_rabin, rsa_core, attacker


def main():
    assert miller_rabin.is_probable_prime(104729)
    assert not miller_rabin.is_probable_prime(104730)
    assert not miller_rabin.is_probable_prime(561)  # Carmichael number
    print("Miller-Rabin OK (incl. Carmichael 561 rejected)")

    pub, priv = rsa_core.generate_keypair(bits=512)
    for m in (0, 1, 42, 123456789):
        c = rsa_core.encrypt_int(m, pub)
        assert rsa_core.decrypt_int(c, priv) == m
        assert rsa_core.decrypt_int_crt(c, priv) == m
    print("RSA 512 round-trip + CRT == plain OK")

    # Generic block splitting: small (test-size) modulus forces 4-byte blocks
    tpub, tpriv = rsa_core.generate_keypair(prime_bits=24)
    key = bytes(range(16))
    blocks = rsa_core.wrap_key(key, tpub, block_size=4)
    assert len(blocks) == 4
    assert rsa_core.unwrap_key(blocks, tpriv, block_size=4) == key
    print(f"Weak-key wrap: n={tpub['n'].bit_length()} bits, 4 blocks, unwrap OK")

    # Real-size modulus: single block
    blocks = rsa_core.wrap_key(key, pub)
    assert rsa_core.unwrap_key(blocks, pub and priv) == key
    print("Real-key wrap: single block, unwrap OK")

    epub, epriv = elgamal.generate_keypair(bits=256)
    h = int.from_bytes(hashlib.sha256(b"paper").digest(), "big")
    r, s = elgamal.sign(h, epriv)
    assert elgamal.verify(h, r, s, epub)
    assert not elgamal.verify(h + 1, r, s, epub)
    print("ElGamal sign/verify OK, tampered hash rejected")

    data = b"CSE 446 Final Exam - sample question paper contents."
    k, iv = aes_wrap.new_key(), aes_wrap.new_iv()
    ct = aes_wrap.encrypt(data, k, iv)
    assert aes_wrap.decrypt(ct, k, iv) == data
    print("AES-128-CBC round-trip OK")

    # Attacker breaks the weak key end to end
    blocks = rsa_core.wrap_key(k, tpub, block_size=4)
    res = attacker.attack_paper(tpub["n"], tpub["e"], blocks, 4, ct, iv)
    assert res["factored"] and res["aes_key_hex"] == k.hex()
    assert res["recovered_paper"] == data.decode()
    print(f"Attacker broke weak key in {res['factor_elapsed']:.3f}s "
          f"({res['divisions']} divisions), paper recovered")
    print("ALL CRYPTO TESTS PASSED")


if __name__ == "__main__":
    t0 = time.time()
    main()
    print(f"({time.time()-t0:.1f}s total)")
