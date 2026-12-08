/* rsa_core.js — RSA, HAND-WRITTEN: key generation, encryption, plain
 * decryption and CRT decryption. Direct JavaScript mirror of
 * crypto_core/rsa_core.py. Primes come from our own Miller-Rabin
 * generator (miller_rabin.js). Keys are plain objects of BigInt values;
 * app.js converts them to strings for localStorage.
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

  /* Generate an RSA key pair.
   * bits: size of the modulus n (two primes of bits/2 each).
   * primeBits: override the prime size (used for the weak 24-bit test key).
   * Returns {publicKey, privateKey}; the private key also carries the CRT
   * parameters dp, dq and qInv. */
  async function generateKeypair(opts) {
    opts = opts || {};
    const bits = opts.bits === undefined ? 2048 : opts.bits;
    const e = opts.e === undefined ? 65537n : BigInt(opts.e);
    let primeBits = opts.primeBits || Math.floor(bits / 2);
    const yieldHook = opts.yieldHook || null;
    while (true) {
      const p = await MR.generatePrime(primeBits, 40, yieldHook);
      const q = await MR.generatePrime(primeBits, 40, yieldHook);
      if (p === q) continue;
      const phi = (p - 1n) * (q - 1n);
      if (BM.gcd(e, phi) !== 1n) continue;
      const n = p * q;
      const d = BM.modInverse(e, phi);
      const publicKey = { n: n, e: e };
      const privateKey = {
        n: n, e: e, d: d, p: p, q: q,
        // CRT parameters, precomputed once at key generation
        dp: d % (p - 1n),
        dq: d % (q - 1n),
        qInv: BM.modInverse(q, p),
      };
      return { publicKey, privateKey };
    }
  }

  /* RSA encryption of one integer m < n: c = m^e mod n. */
  function encryptInt(m, publicKey) {
    const n = publicKey.n, e = publicKey.e;
    if (!(m >= 0n && m < n)) throw new Error("message integer must be in [0, n)");
    return BM.modPow(m, e, n);
  }

  /* Plain RSA decryption: m = c^d mod n. */
  function decryptInt(c, privateKey) {
    return BM.modPow(c, privateKey.d, privateKey.n);
  }

  /* RSA decryption using the Chinese Remainder Theorem (about 4x faster).
   * m1 = c^dp mod p ; m2 = c^dq mod q ; h = qInv*(m1-m2) mod p ; m = m2 + h*q */
  function decryptIntCrt(c, privateKey) {
    const p = privateKey.p, q = privateKey.q;
    const m1 = BM.modPow(c, privateKey.dp, p);
    const m2 = BM.modPow(c, privateKey.dq, q);
    const h = ((privateKey.qInv * (m1 - m2)) % p + p) % p;
    return m2 + h * q;
  }

  /* ------------------------------------------------------------------
   * AES-key wrapping with generic block splitting (same as Python).
   * The 16-byte AES key is cut into blocks whose integer value is always
   * < n. For a 2048-bit n that is a single block; for the weak ~48-bit
   * test n the caller forces 4-byte blocks.
   * ------------------------------------------------------------------ */

  /* Largest safe block size in bytes for modulus n (value must stay < n). */
  function blockSizeFor(n, keyLen) {
    keyLen = keyLen === undefined ? 16 : keyLen;
    const maxBytes = Math.floor((BM.bitLength(n) - 1) / 8);
    return Math.max(1, Math.min(keyLen, maxBytes));
  }

  /* Encrypt keyBytes (Uint8Array) with RSA, block by block.
   * Returns an array of BigInt ciphertext blocks. */
  function wrapKey(keyBytes, publicKey, blockSize) {
    if (blockSize === undefined || blockSize === null) {
      blockSize = blockSizeFor(publicKey.n, keyBytes.length);
    }
    const blocks = [];
    for (let i = 0; i < keyBytes.length; i += blockSize) {
      const chunk = keyBytes.subarray(i, i + blockSize);
      const m = BM.bytesToBigInt(chunk);
      blocks.push(encryptInt(m, publicKey));
    }
    return blocks;
  }

  /* Decrypt the blocks (CRT by default) and re-join them into the key. */
  function unwrapKey(blocks, privateKey, keyLen, blockSize, useCrt) {
    keyLen = keyLen === undefined ? 16 : keyLen;
    useCrt = useCrt === undefined ? true : useCrt;
    if (blockSize === undefined || blockSize === null) {
      blockSize = blockSizeFor(privateKey.n, keyLen);
    }
    const out = new Uint8Array(keyLen);
    const last = blocks.length - 1;
    for (let idx = 0; idx < blocks.length; idx++) {
      const m = useCrt ? decryptIntCrt(blocks[idx], privateKey)
                       : decryptInt(blocks[idx], privateKey);
      const size = idx < last ? blockSize : keyLen - blockSize * last;
      const bytes = BM.bigIntToBytes(m, size);
      out.set(bytes, idx * blockSize);
    }
    return out;
  }

  const api = {
    generateKeypair, encryptInt, decryptInt, decryptIntCrt,
    blockSizeFor, wrapKey, unwrapKey,
    extendedGcd: BM.extendedGcd, modInverse: BM.modInverse,
  };
  root.SE = root.SE || {};
  root.SE.rsaCore = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
