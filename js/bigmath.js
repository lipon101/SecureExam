/* bigmath.js — BigInt helpers shared by all SecureExam crypto modules.
 *
 * JavaScript mirror of the small utilities the Python version gets from
 * the standard library (pow with modulus, secrets, int <-> bytes).
 * Everything here is hand-written on top of BigInt.
 */
(function (root) {
  "use strict";

  /* Cryptographically secure random bytes (browser, Web Worker and
   * Node 19+ all provide globalThis.crypto). */
  function randomBytes(n) {
    const out = new Uint8Array(n);
    root.crypto.getRandomValues(out);
    return out;
  }

  function bytesToBigInt(bytes) {
    let v = 0n;
    for (const b of bytes) v = (v << 8n) | BigInt(b);
    return v;
  }

  /* BigInt -> exactly `size` bytes, big-endian (Python: int.to_bytes). */
  function bigIntToBytes(v, size) {
    const out = new Uint8Array(size);
    let x = v;
    for (let i = size - 1; i >= 0; i--) {
      out[i] = Number(x & 0xffn);
      x >>= 8n;
    }
    if (x !== 0n) throw new Error("integer does not fit in " + size + " bytes");
    return out;
  }

  function bitLength(v) {
    return v === 0n ? 0 : v.toString(2).length;
  }

  /* Uniform random BigInt with exactly `bits` bits of randomness
   * (mirror of Python secrets.randbits: top bits beyond `bits` are masked). */
  function randbits(bits) {
    const nbytes = Math.ceil(bits / 8);
    const bytes = randomBytes(nbytes);
    let v = bytesToBigInt(bytes);
    const excess = nbytes * 8 - bits;
    if (excess > 0) v &= (1n << BigInt(bits)) - 1n;
    return v;
  }

  /* Uniform random BigInt in [0, n) — mirror of Python secrets.randbelow
   * (rejection sampling, so there is no modulo bias). */
  function randbelow(n) {
    if (n <= 0n) throw new Error("randbelow: bound must be positive");
    const bits = bitLength(n);
    while (true) {
      const v = randbits(bits);
      if (v < n) return v;
    }
  }

  /* Modular exponentiation: base^exp mod mod (square-and-multiply). */
  function modPow(base, exp, mod) {
    if (mod === 1n) return 0n;
    let result = 1n;
    let b = ((base % mod) + mod) % mod;
    let e = exp;
    while (e > 0n) {
      if (e & 1n) result = (result * b) % mod;
      e >>= 1n;
      b = (b * b) % mod;
    }
    return result;
  }

  function gcd(a, b) {
    a = a < 0n ? -a : a;
    b = b < 0n ? -b : b;
    while (b !== 0n) {
      const t = a % b;
      a = b;
      b = t;
    }
    return a;
  }

  /* Extended Euclidean Algorithm: returns [g, x, y] with a*x + b*y = g.
   * Iterative version of the recursive Python rsa_core.extended_gcd. */
  function extendedGcd(a, b) {
    let oldR = a, r = b;
    let oldS = 1n, s = 0n;
    let oldT = 0n, t = 1n;
    while (r !== 0n) {
      const q = oldR / r;
      [oldR, r] = [r, oldR - q * r];
      [oldS, s] = [s, oldS - q * s];
      [oldT, t] = [t, oldT - q * t];
    }
    return [oldR, oldS, oldT];
  }

  /* Modular inverse via the Extended Euclidean Algorithm
   * (mirror of Python rsa_core.mod_inverse). */
  function modInverse(a, m) {
    const [g, x] = extendedGcd(((a % m) + m) % m, m);
    if (g !== 1n) throw new Error("no modular inverse exists");
    return ((x % m) + m) % m;
  }

  /* Integer square root (Newton's method) — mirror of Python math.isqrt. */
  function isqrt(n) {
    if (n < 0n) throw new Error("isqrt of negative");
    if (n < 2n) return n;
    let x = 1n << BigInt(Math.ceil(bitLength(n) / 2));
    let y = (x + n / x) >> 1n;
    while (y < x) {
      x = y;
      y = (x + n / x) >> 1n;
    }
    return x;
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.substr(i * 2, 2), 16);
    }
    return out;
  }

  const api = {
    randomBytes, bytesToBigInt, bigIntToBytes, bitLength, randbits,
    randbelow, modPow, gcd, extendedGcd, modInverse, isqrt,
    bytesToHex, hexToBytes,
  };
  root.SE = root.SE || {};
  root.SE.bigmath = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
