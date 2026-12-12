/* inspector.js — "Under the hood": a running, timestamped record of
 * everything SecureExam actually does, in the order it happens.
 *
 * app.js calls SE.inspector.add(type, text, {plain, full}) after every
 * real operation (key generation, hashing, signing, encryption, checks,
 * attacks). Nothing here computes anything itself — it only records
 * values the operations already produced. `text` is HTML (callers
 * escape values); `full` is plain text shown on expand, with a copy
 * button. One short plain-language line per operation type explains
 * what the step means. The log lives in memory only, for the session.
 */
(function (root) {
  "use strict";

  const PLAIN = {
    account: "An account holds a public key anyone may see and a private key only its owner holds.",
    keygen_rsa: "Two large primes were multiplied to make this key. Multiplying is easy; splitting the result back into the primes is the hard part.",
    keygen_elgamal: "A second key pair, used only for signing. It proves which teacher sent a paper.",
    session: "Signing in compares a fingerprint of the password, never the password itself.",
    hash: "A fingerprint of the paper. Change even one letter and this fingerprint changes completely.",
    sign: "The teacher stamps the fingerprint with a private key. Anyone can check the stamp; only the teacher could have made it.",
    aes: "The paper is locked with a brand-new random key that is used for this paper only.",
    wrap: "The paper's key is itself locked with the controller's public key, so only the controller can unlock it.",
    unwrap: "The controller unlocks the paper's key with a private key, using the CRT shortcut.",
    decrypt: "The paper itself is unlocked with the key recovered in the step above.",
    hash_check: "The fingerprint is worked out again from the opened paper and compared with the one that was signed.",
    sig_check: "The teacher's stamp is checked against the fingerprint. If either was altered, this check fails.",
    refused: "A check failed, so the paper stays closed. That refusal is the protection working.",
    tampered: "One byte in a copy was changed on purpose, to show what happens to a paper that has been altered.",
    attack_start: "The attacker holds only the locked paper, the locked key and the public key. The one way in is to split n back into its two primes.",
    attack_found: "n is split. From the two primes the private key can be rebuilt — a key this small cannot protect anything.",
    attack_fail: "Time ran out with n still in one piece. At 2,048 bits, splitting it is beyond reach.",
    attack_stopped: "The attack was stopped early, so it proved nothing either way.",
    lab_hash: "You changed the input and the fingerprint followed at once. The new fingerprint cannot be predicted from the old one.",
    rsa_lab: "The same mathematics as the real keys, with numbers small enough to see every step.",
    paper_stored: "What is kept is the locked paper and its checks — never the readable paper.",
    paper: "This is the paper that will be protected. Right now it is plain, readable text.",
  };

  let logEl = null, pauseBtn = null;
  let paused = false;
  let buffer = [];
  let liveEl = null;
  let seq = 0;
  const fulls = new Map();
  const MAX_ENTRIES = 250;

  function stamp() {
    return new Date().toLocaleTimeString("en-GB", { hour12: false });
  }
  function escHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[c]));
  }

  function buildEntry(type, text, opts) {
    opts = opts || {};
    const plain = opts.plain || PLAIN[type] || "";
    const el = document.createElement("div");
    el.className = "ins-entry";
    let html = '<div class="ins-head"><span class="ins-time">' + stamp() +
      '</span><span class="ins-text">' + text + "</span></div>";
    if (plain) html += '<div class="ins-plain">' + escHtml(plain) + "</div>";
    if (opts.full) {
      const id = "insf" + (++seq);
      fulls.set(id, opts.full);
      html += '<button type="button" class="ins-expand" data-ins-expand="' +
        id + '">Full value</button>' +
        '<div class="ins-full hidden" id="' + id + '">' +
        '<span class="mono">' + escHtml(opts.full) + "</span>" +
        '<button type="button" class="ins-copy" data-ins-copy="' + id +
        '">Copy</button></div>';
    }
    el.innerHTML = html;
    return el;
  }

  function append(el) {
    if (!logEl) return;
    const ph = logEl.querySelector(".ins-empty");
    if (ph) ph.remove();
    logEl.appendChild(el);
    while (logEl.children.length > MAX_ENTRIES) {
      const first = logEl.children[0];
      if (first === liveEl && logEl.children.length > 1) {
        logEl.removeChild(logEl.children[1]);
      } else {
        logEl.removeChild(first);
      }
    }
    const panel = document.getElementById("inspector");
    if (panel) panel.scrollTop = panel.scrollHeight;
    logEl.scrollTop = logEl.scrollHeight;
  }

  function add(type, text, opts) {
    const el = buildEntry(type, text, opts);
    if (paused) { buffer.push(el); refreshPauseLabel(); return el; }
    append(el);
    return el;
  }

  /* A single entry that is updated in place while a long operation
   * (the attack) runs, then finalised with endLive(). */
  function updateLive(type, text, opts) {
    if (!liveEl) {
      liveEl = add(type, text, opts);
      return liveEl;
    }
    const t = liveEl.querySelector(".ins-text");
    if (t) t.innerHTML = text;
    return liveEl;
  }
  function endLive() { liveEl = null; }

  function refreshPauseLabel() {
    if (!pauseBtn) return;
    pauseBtn.textContent = paused
      ? "Resume" + (buffer.length ? " (" + buffer.length + " held)" : "")
      : "Pause";
  }

  function init() {
    logEl = document.getElementById("inspector-log");
    pauseBtn = document.getElementById("inspector-pause");
    const clearBtn = document.getElementById("inspector-clear");
    if (!logEl) return;
    if (pauseBtn) {
      pauseBtn.addEventListener("click", () => {
        paused = !paused;
        if (!paused) {
          const held = buffer; buffer = [];
          for (const el of held) append(el);
        }
        refreshPauseLabel();
      });
    }
    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        logEl.innerHTML = "";
        buffer = [];
        liveEl = null;
        fulls.clear();
        refreshPauseLabel();
      });
    }
    logEl.addEventListener("click", async (e) => {
      const ex = e.target.closest("[data-ins-expand]");
      if (ex) {
        const full = document.getElementById(ex.dataset.insExpand);
        if (full) {
          full.classList.toggle("hidden");
          ex.textContent = full.classList.contains("hidden")
            ? "Full value" : "Hide";
        }
        return;
      }
      const cp = e.target.closest("[data-ins-copy]");
      if (cp) {
        try {
          await navigator.clipboard.writeText(
            fulls.get(cp.dataset.insCopy) || "");
          cp.classList.add("copied");
          cp.textContent = "Copied";
          setTimeout(() => {
            cp.classList.remove("copied");
            cp.textContent = "Copy";
          }, 1200);
        } catch (err) { /* clipboard unavailable; value stays selectable */ }
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else { init(); }

  const api = { add, updateLive, endLive, PLAIN };
  root.SE = root.SE || {};
  root.SE.inspector = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
