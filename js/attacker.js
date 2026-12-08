/* attacker.js — trial-division factoring attack, HAND-WRITTEN.
 * Direct JavaScript mirror of crypto_core/attacker.py.
 *
 * The attacker is given ONLY: the encrypted paper, the encrypted AES key
 * block(s), and the controller's public key (n, e). From those alone this
 * module tries to factor n; if it succeeds, phi(n) and d follow, the AES
 * key is recovered block by block, and the paper can be decrypted.
 */
(function (root) {
  "use strict";
  let BM, AES;
  if (typeof require === "function") {
    try {
      BM = require("./bigmath.js");
      AES = require("./aes_wrap.js");
    } catch (e) { /* browser/worker */ }
  }
  if (!BM) BM = root.SE.bigmath;
  if (!AES) AES = root.SE.aesWrap;

  function nowSeconds() {
    return (typeof performance !== "undefined" ? performance.now() : Date.now()) / 1000;
  }

  /* Try to factor n by trial division with odd divisors up to sqrt(n).
   * options: { timeLimit (s, default 60), progress(divisions, elapsed),
   *            yieldHook, shouldStop } — yieldHook is awaited at each
   * progress point so a main-thread fallback can repaint; the Worker
   * passes null. shouldStop (optional) is polled at each progress point
   * and ends the search early with stoppedBy "user".
   * Returns {factored, p, q, divisions, elapsed, stoppedBy} with
   * stoppedBy "found" | "timeout" | "exhausted" | "user" (the first
   * three are the same as Python). */
  async function trialDivisionFactor(n, options) {
    options = options || {};
    const timeLimit = options.timeLimit === undefined ? 60.0 : options.timeLimit;
    const progress = options.progress || null;
    const yieldHook = options.yieldHook || null;
    const start = nowSeconds();
    if (n % 2n === 0n) {
      return { factored: true, p: 2n, q: n / 2n, divisions: 1,
               elapsed: nowSeconds() - start, stoppedBy: "found" };
    }
    const limit = BM.isqrt(n);
    let divisions = 0;
    let d = 3n;
    while (d <= limit) {
      divisions += 1;
      if (n % d === 0n) {
        return { factored: true, p: d, q: n / d, divisions: divisions,
                 elapsed: nowSeconds() - start, stoppedBy: "found" };
      }
      d += 2n;
      if (divisions % 200000 === 0) {
        const elapsed = nowSeconds() - start;
        if (yieldHook) await yieldHook(divisions, elapsed);
        else if (progress) progress(divisions, elapsed);
        if (options.shouldStop && options.shouldStop()) {
          return { factored: false, p: null, q: null, divisions: divisions,
                   elapsed: elapsed, stoppedBy: "user" };
        }
        if (elapsed >= timeLimit) {
          return { factored: false, p: null, q: null, divisions: divisions,
                   elapsed: elapsed, stoppedBy: "timeout" };
        }
      }
    }
    return { factored: false, p: null, q: null, divisions: divisions,
             elapsed: nowSeconds() - start, stoppedBy: "exhausted" };
  }

  /* Full attack on one intercepted paper. Mirrors Python attack_paper():
   * returns a result object with every step value the Attacker screen
   * displays. encKeyBlocks is an array of BigInt, encPaper/iv Uint8Array. */
  async function attackPaper(n, e, encKeyBlocks, blockSize, encPaper, iv, options) {
    options = options || {};
    const result = { nBits: BM.bitLength(n), e: e };
    const fac = await trialDivisionFactor(n, options);
    result.factored = fac.factored;
    result.divisions = fac.divisions;
    result.factorElapsed = fac.elapsed;
    result.stoppedBy = fac.stoppedBy;
    result.sqrtNEstimate =
      "about 2^" + Math.floor(BM.bitLength(n) / 2) + " divisions " +
      "(sqrt(n) for a " + BM.bitLength(n) + "-bit modulus)";
    if (!fac.factored) return result;

    const p = fac.p, q = fac.q;
    const phi = (p - 1n) * (q - 1n);
    const d = BM.modInverse(e, phi);
    // Decrypt each AES-key block with the recovered private exponent d.
    const keyLen = 16;
    const aesKey = new Uint8Array(keyLen);
    const last = encKeyBlocks.length - 1;
    for (let idx = 0; idx < encKeyBlocks.length; idx++) {
      const m = BM.modPow(encKeyBlocks[idx], d, n);
      const size = idx < last ? blockSize : keyLen - blockSize * last;
      aesKey.set(BM.bigIntToBytes(m, size), idx * blockSize);
    }
    const paperBytes = await AES.decrypt(encPaper, aesKey, iv);
    result.p = p;
    result.q = q;
    result.phi = phi;
    result.d = d;
    result.aesKeyHex = BM.bytesToHex(aesKey);
    result.recoveredPaper = new TextDecoder("utf-8").decode(paperBytes);
    result.recoveredPaperBytes = paperBytes;
    return result;
  }

  const api = { trialDivisionFactor, attackPaper };
  root.SE = root.SE || {};
  root.SE.attacker = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
