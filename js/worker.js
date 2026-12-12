/* worker.js — Web Worker for the two slow jobs in SecureExam:
 *   1. RSA-2048 (+ ElGamal) key generation at registration
 *   2. the trial-division attack (up to the 60-second hard stop)
 * Running them here keeps the page responsive. The worker loads the same
 * hand-written crypto modules the page uses (importScripts below), so
 * there is exactly one implementation of every algorithm.
 *
 * app.js builds this worker from a Blob whose source is this file plus
 * the module files inlined ahead of it (see buildWorkerSource in app.js);
 * if that is impossible it falls back to running the same functions on
 * the main thread.
 */
"use strict";

/* When built as a Blob by app.js, the modules are already inlined and
 * SE is populated; when this file is used directly as a worker script,
 * load them from the same folder instead. */
if (typeof globalThis.SE === "undefined" || !globalThis.SE.rsaCore) {
  importScripts("bigmath.js", "miller_rabin.js", "rsa_core.js",
                "elgamal.js", "aes_wrap.js", "attacker.js");
}

const BM = globalThis.SE.bigmath;
const RSA = globalThis.SE.rsaCore;
const ELG = globalThis.SE.elgamal;
const ATK = globalThis.SE.attacker;

function intsToStrs(obj) {
  if (obj === null || obj === undefined) return null;
  const out = {};
  for (const k of Object.keys(obj)) out[k] = String(obj[k]);
  return out;
}
function strsToInts(obj) {
  const out = {};
  for (const k of Object.keys(obj)) out[k] = BigInt(obj[k]);
  return out;
}

self.onmessage = async function (ev) {
  const msg = ev.data;
  try {
    if (msg.type === "keygen") {
      // Candidate counter: generatePrime's yieldHook fires once per
      // REJECTED candidate, so the exact number of candidates tested is
      // (hook calls + number of primes successfully generated).
      let rejected = 0;
      let lastPost = 0;
      const countingHook = async () => {
        rejected += 1;
        const t = performance.now();
        if (t - lastPost >= 30) {
          lastPost = t;
          self.postMessage({
            type: "keygen_progress", jobId: msg.jobId,
            candidatesRejected: rejected,
          });
        }
      };
      // RSA key pair (weak 24-bit primes for the Test Controller option)
      let t0 = performance.now();
      const rsa = msg.weak
        ? await RSA.generateKeypair({ primeBits: 24, yieldHook: countingHook })
        : await RSA.generateKeypair({ bits: 2048, yieldHook: countingHook });
      const rsaTime = (performance.now() - t0) / 1000;
      const rsaCandidates = rejected + 2; // two primes were accepted
      // ElGamal key pair for teachers only
      let elg = null, elgamalTime = null, elgamalCandidates = null;
      if (msg.isTeacher) {
        rejected = 0;
        t0 = performance.now();
        elg = await ELG.generateKeypair(512, countingHook);
        elgamalTime = (performance.now() - t0) / 1000;
        elgamalCandidates = rejected + 1; // one prime was accepted
      }
      self.postMessage({
        type: "keygen_result",
        jobId: msg.jobId,
        rsaPublic: intsToStrs(rsa.publicKey),
        rsaPrivate: intsToStrs(rsa.privateKey),
        elgamalPublic: elg ? intsToStrs(elg.publicKey) : null,
        elgamalPrivate: elg ? intsToStrs(elg.privateKey) : null,
        rsaTime: rsaTime,
        elgamalTime: elgamalTime,
        rsaCandidatesTested: rsaCandidates,
        elgamalCandidatesTested: elgamalCandidates,
      });
    } else if (msg.type === "attack") {
      const n = BigInt(msg.n);
      const e = BigInt(msg.e);
      const blocks = msg.blocks.map((b) => BigInt(b));
      const encPaper = BM.hexToBytes(msg.encPaperHex);
      const iv = BM.hexToBytes(msg.ivHex);
      const res = await ATK.attackPaper(n, e, blocks, msg.blockSize,
        encPaper, iv, {
          timeLimit: 60.0,
          progress: (divisions, elapsed) => {
            self.postMessage({ type: "attack_progress", jobId: msg.jobId, divisions, elapsed });
          },
        });
      self.postMessage({
        type: "attack_result",
        jobId: msg.jobId,
        result: {
          nBits: res.nBits,
          e: String(res.e),
          factored: res.factored,
          divisions: res.divisions,
          factorElapsed: res.factorElapsed,
          stoppedBy: res.stoppedBy,
          sqrtNEstimate: res.sqrtNEstimate,
          p: res.p !== undefined ? String(res.p) : null,
          q: res.q !== undefined ? String(res.q) : null,
          phi: res.phi !== undefined ? String(res.phi) : null,
          d: res.d !== undefined ? String(res.d) : null,
          aesKeyHex: res.aesKeyHex || null,
          recoveredPaper: res.recoveredPaper || null,
        },
      });
    }
  } catch (err) {
    self.postMessage({ type: "error", jobId: msg.jobId, message: String(err && err.message || err) });
  }
};
