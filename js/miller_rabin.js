/* miller_rabin.js — Miller-Rabin primality test and prime generation.
 * HAND-WRITTEN, a direct JavaScript mirror of crypto_core/miller_rabin.py.
 * No library prime generation is used anywhere in SecureExam.
 */
(function (root) {
  "use strict";
  let BM;
  if (typeof require === "function") {
    try { BM = require("./bigmath.js"); } catch (e) { /* browser/worker */ }
  }
  if (!BM) BM = root.SE.bigmath;

  // Small primes for a fast trial-division sieve before Miller-Rabin.
  const SMALL_PRIMES = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67,
    71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149,
  ].map((p) => BigInt(p));

  /* Miller-Rabin probabilistic primality test (40 rounds by default).
   * Write n-1 = 2^s * d with d odd. For each random base a, n is composite
   * if a^d != 1 (mod n) and a^(2^r * d) != -1 (mod n) for every 0 <= r < s.
   * A composite passes one round with probability at most 1/4, so after
   * `rounds` rounds the error probability is at most 4^-rounds. */
  function isProbablePrime(n, rounds) {
    rounds = rounds === undefined ? 40 : rounds;
    if (n < 2n) return false;
    for (const p of SMALL_PRIMES) {
      if (n % p === 0n) return n === p;
    }
    // n - 1 = 2^s * d
    let s = 0n;
    let d = n - 1n;
    while ((d & 1n) === 0n) {
      s += 1n;
      d >>= 1n;
    }
    for (let i = 0; i < rounds; i++) {
      const a = BM.randbelow(n - 3n) + 2n; // random base in [2, n-2]
      let x = BM.modPow(a, d, n);
      if (x === 1n || x === n - 1n) continue;
      let composite = true;
      for (let r = 1n; r < s; r++) {
        x = (x * x) % n;
        if (x === n - 1n) { composite = false; break; }
      }
      if (composite) return false; // definitely composite
    }
    return true; // probably prime
  }

  /* Generate a probable prime of exactly `bits` bits using Miller-Rabin.
   * `yieldHook` (optional) is awaited between candidates so a main-thread
   * fallback can keep the page responsive; the Web Worker path passes null. */
  async function generatePrime(bits, rounds, yieldHook) {
    rounds = rounds === undefined ? 40 : rounds;
    if (bits < 2) throw new Error("bits must be >= 2");
    while (true) {
      // Random odd candidate with the top bit set (exact bit length).
      let candidate = BM.randbits(bits);
      // Force the top TWO bits (as OpenSSL does): the prime has exactly
      // `bits` bits and the product of two such primes has exactly
      // 2*bits bits, so a "2048-bit" RSA modulus is never 2047 bits.
      candidate |= 1n << BigInt(bits - 1);
      if (bits > 2) candidate |= 1n << BigInt(bits - 2);
      candidate |= 1n;                     // force odd
      // Fast rejection: divisible by a small prime?
      let sieved = false;
      for (const p of SMALL_PRIMES) {
        if (p < candidate && candidate % p === 0n) { sieved = true; break; }
      }
      if (sieved) {
        if (yieldHook) await yieldHook();
        continue;
      }
      if (isProbablePrime(candidate, rounds)) return candidate;
      if (yieldHook) await yieldHook();
    }
  }

  const api = { isProbablePrime, generatePrime, SMALL_PRIMES };
  root.SE = root.SE || {};
  root.SE.millerRabin = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
