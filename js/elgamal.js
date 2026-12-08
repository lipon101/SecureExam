/* elgamal.js — ElGamal digital signature, HAND-WRITTEN (teachers only,
 * for signing). Direct JavaScript mirror of crypto_core/elgamal.py.
 *
 * Key: prime p (own Miller-Rabin prime), generator g, private x,
 * public y = g^x mod p.
 * Sign: for hash integer H (mod p-1), pick a FRESH random k with
 * gcd(k, p-1) = 1; r = g^k mod p; s = (H - x*r) * k^-1 mod (p-1).
 * Verify: g^H == y^r * r^s (mod p).
 */
(function (root) {
  "use strict";
  let BM, MR;
  if (typeof require === "function") {
    try {
      BM = require("./bigmath.js");
      MR = require("./miller_rabin.js");
    } catch (e) { /* browser/worker */ }
  }
  if (!BM) BM = root.SE.bigmath;
  if (!MR) MR = root.SE.millerRabin;

  /* Find a generator of the multiplicative group mod p (mirrors the
   * Python helper, including its trial-division cap and g = 2 fallback;
   * verification maths does not depend on g being a full generator). */
  function findGenerator(p) {
    const n = p - 1n;
    const factors = new Set();
    let d = 2n;
    let m = n;
    let limit = BM.isqrt(m) + 1n;
    while (d <= limit && d < 100000n) {
      while (m % d === 0n) {
        factors.add(d);
        m /= d;
      }
      d += d === 2n ? 1n : 2n;
      limit = BM.isqrt(m) + 1n;
    }
    if (m > 1n) factors.add(m);
    if (factors.size === 0) return 2n;
    for (let g = 2n; g < 200n; g++) {
      let ok = true;
      for (const f of factors) {
        if (BM.modPow(g, (p - 1n) / f, p) === 1n) { ok = false; break; }
      }
      if (ok) return g;
    }
    return 2n;
  }

  /* Generate an ElGamal key pair (512-bit prime by default).
   * Returns {publicKey, privateKey}. */
  async function generateKeypair(bits, yieldHook) {
    bits = bits === undefined ? 512 : bits;
    const p = await MR.generatePrime(bits, 40, yieldHook || null);
    const g = findGenerator(p);
    const x = BM.randbelow(p - 3n) + 2n; // private key in [2, p-2]
    const y = BM.modPow(g, x, p);
    return {
      publicKey: { p: p, g: g, y: y },
      privateKey: { p: p, g: g, x: x },
    };
  }

  /* Sign a hash integer (BigInt). Returns [r, s]. A fresh k is used every
   * time — reusing k would leak the private key x. */
  function sign(hashInt, privateKey) {
    const p = privateKey.p, g = privateKey.g, x = privateKey.x;
    const h = ((hashInt % (p - 1n)) + (p - 1n)) % (p - 1n);
    while (true) {
      const k = BM.randbelow(p - 3n) + 2n;
      if (BM.gcd(k, p - 1n) !== 1n) continue;
      const r = BM.modPow(g, k, p);
      if (r === 0n) continue;
      const s = (((h - x * r) * BM.modInverse(k, p - 1n)) % (p - 1n) + (p - 1n)) % (p - 1n);
      if (s !== 0n) return [r, s];
    }
  }

  /* Verify signature (r, s) on a hash integer: g^H == y^r * r^s (mod p). */
  function verify(hashInt, r, s, publicKey) {
    const p = publicKey.p, g = publicKey.g, y = publicKey.y;
    if (!(r > 0n && r < p && s > 0n && s < p - 1n)) return false;
    const h = ((hashInt % (p - 1n)) + (p - 1n)) % (p - 1n);
    const left = BM.modPow(g, h, p);
    const right = (BM.modPow(y, r, p) * BM.modPow(r, s, p)) % p;
    return left === right;
  }

  const api = { generateKeypair, sign, verify, findGenerator };
  root.SE = root.SE || {};
  root.SE.elgamal = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
