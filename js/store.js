/* store.js — browser storage for the static (web) edition of SecureExam.
 *
 * It models the same split as the Python version's data/ folder:
 *   - a PUBLIC store in localStorage (the "server" side): user records
 *     with PUBLIC keys only, paper metadata and the encrypted papers;
 *   - a PRIVATE store in a separate localStorage key (the "user's side"):
 *     each user's RSA and ElGamal private keys.
 * In this web edition both live in the visitor's own browser — there is
 * no server at all. Nothing (public or private) ever leaves the browser.
 */
(function (root) {
  "use strict";

  const PUBLIC_LS = "secureexam_public_store_v1";
  const PRIVATE_LS = "secureexam_private_store_v1";
  const SESSION_SS = "secureexam_session_username";

  function loadStore() {
    try {
      const raw = localStorage.getItem(PUBLIC_LS);
      if (raw) return JSON.parse(raw);
    } catch (e) { /* corrupted storage -> start fresh */ }
    return { users: [], papers: [], attacks: [] };
  }

  function saveStore(store) {
    localStorage.setItem(PUBLIC_LS, JSON.stringify(store));
  }

  function loadPrivates() {
    try {
      const raw = localStorage.getItem(PRIVATE_LS);
      if (raw) return JSON.parse(raw);
    } catch (e) { /* ignore */ }
    return {};
  }

  function savePrivate(username, privateData) {
    const all = loadPrivates();
    all[username] = privateData;
    localStorage.setItem(PRIVATE_LS, JSON.stringify(all));
  }

  function loadPrivate(username) {
    const all = loadPrivates();
    return all[username] || null;
  }

  function setSession(username) {
    if (username) sessionStorage.setItem(SESSION_SS, username);
    else sessionStorage.removeItem(SESSION_SS);
  }

  function getSession() {
    return sessionStorage.getItem(SESSION_SS);
  }

  function findUser(store, username) {
    return store.users.find((u) => u.username === username) || null;
  }

  /* Same slug rule as the Python version. */
  function slugify(name, store) {
    const base = name.toLowerCase().replace(/[^a-z0-9]+/g, "_")
      .replace(/^_+|_+$/g, "") || "user";
    let slug = base, i = 2;
    while (findUser(store, slug)) {
      slug = base + "_" + i;
      i += 1;
    }
    return slug;
  }

  /* BigInt <-> string conversion for storage (JSON has no BigInt). */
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

  const api = {
    loadStore, saveStore, savePrivate, loadPrivate,
    setSession, getSession, findUser, slugify, intsToStrs, strsToInts,
  };
  root.SE = root.SE || {};
  root.SE.store = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
