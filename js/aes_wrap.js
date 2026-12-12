/* aes_wrap.js — AES-128-CBC via the WebCrypto API (crypto.subtle), the
 * JavaScript counterpart of the Python version's pycryptodome use (the
 * one library cipher the project brief allows). WebCrypto's AES-CBC
 * applies PKCS7 padding, exactly like the Python pad/unpad pair.
 * Fresh key and IV for every paper. Works in browsers, Web Workers and
 * Node 19+ (all provide globalThis.crypto.subtle).
 */
(function (root) {
  "use strict";
  let BM;
  if (typeof require === "function") {
    try { BM = require("./bigmath.js"); } catch (e) { /* browser/worker */ }
  }
  if (!BM) BM = root.SE.bigmath;

  const KEY_SIZE = 16; // AES-128, as fixed by the brief's attack section

  function newKey() {
    return BM.randomBytes(KEY_SIZE);
  }

  function newIv() {
    return BM.randomBytes(16); // AES block size
  }

  async function importKey(keyBytes) {
    return root.crypto.subtle.importKey(
      "raw", keyBytes, { name: "AES-CBC" }, false, ["encrypt", "decrypt"]);
  }

  async function encrypt(plaintextBytes, keyBytes, ivBytes) {
    const key = await importKey(keyBytes);
    const ct = await root.crypto.subtle.encrypt(
      { name: "AES-CBC", iv: ivBytes }, key, plaintextBytes);
    return new Uint8Array(ct);
  }

  /* Throws if the padding is invalid (e.g. wrong key), exactly like the
   * Python unpad() — the caller treats that as a failed opening. */
  async function decrypt(ciphertextBytes, keyBytes, ivBytes) {
    const key = await importKey(keyBytes);
    const pt = await root.crypto.subtle.decrypt(
      { name: "AES-CBC", iv: ivBytes }, key, ciphertextBytes);
    return new Uint8Array(pt);
  }

  /* SHA-256 via WebCrypto (the hashlib counterpart the brief allows).
   * Returns the digest as a Uint8Array. */
  async function sha256(bytes) {
    const d = await root.crypto.subtle.digest("SHA-256", bytes);
    return new Uint8Array(d);
  }

  const api = { KEY_SIZE, newKey, newIv, encrypt, decrypt, sha256 };
  root.SE = root.SE || {};
  root.SE.aesWrap = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
