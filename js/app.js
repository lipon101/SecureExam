/* app.js — SecureExam.
 *
 * Views: Accounts (register / sign in / the full-flow run), Teacher
 * (send a paper), Exam Controller (received papers / open), Attacker,
 * and Labs (Hash / RSA / Attack). The two slow jobs — RSA-2048 key
 * generation and the 60-second trial-division attack — run in a Web
 * Worker built from the same crypto module files, so the page never
 * freezes; if a Worker cannot be started (e.g. some file:// setups),
 * the same functions run on the main thread with repaint yields.
 * Every value displayed is computed live by the crypto modules, and
 * every operation is also written to the "Under the hood" inspector
 * (SE.inspector) with the values it produced.
 */
(function () {
  "use strict";
  const BM = globalThis.SE.bigmath;
  const MR = globalThis.SE.millerRabin;
  const RSA = globalThis.SE.rsaCore;
  const ELG = globalThis.SE.elgamal;
  const AES = globalThis.SE.aesWrap;
  const ATK = globalThis.SE.attacker;
  const STORE = globalThis.SE.store;
  const INS = globalThis.SE.inspector;

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));

  /* Same truncation as the Python trunc() Jinja filter. */
  function trunc(value, head, tail) {
    head = head === undefined ? 16 : head;
    tail = tail === undefined ? 8 : tail;
    const s = String(value);
    if (s.length <= head + tail + 1) return s;
    return s.slice(0, head) + "…" + s.slice(s.length - tail);
  }
  const fmtInt = (n) => Number(n).toLocaleString("en-US");
  const nextFrame = () => new Promise((r) =>
    requestAnimationFrame(() => setTimeout(r, 10)));

  /* Real clock times, from the visitor's own browser. */
  function fmtClock(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (isNaN(d)) return "—";
    return d.toLocaleTimeString("en-GB", { hour12: false });
  }
  function fmtWhen(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (isNaN(d)) return "—";
    return d.toLocaleDateString("en-GB", {
      day: "numeric", month: "short", year: "numeric",
    }) + ", " + d.toLocaleTimeString("en-GB", { hour12: false });
  }
  function fmtSize(bytes) {
    if (bytes < 1024) return bytes + " bytes";
    return (bytes / 1024).toFixed(1) + " KB";
  }
  const monoSpan = (v) => '<span class="mono">' + esc(v) + "</span>";

  /* The office paper built into the app: a realistic CSE 446 final
   * exam, sent under its real file name. */
  const BUILTIN_PAPER_NAME = "CSE-446_Final_Exam.pdf";
  const BUILTIN_PAPER = [
    "Bangladesh University of Business and Technology",
    "Department of Computer Science and Engineering",
    "Final Examination",
    "Course: CSE 446 — Introduction to Cryptography",
    "Time: 3 hours        Full marks: 60",
    "",
    "Answer any five questions. All questions carry equal marks.",
    "",
    "1. Define a prime number. State the Miller-Rabin primality test and",
    "   explain why a Carmichael number fools the Fermat test but not",
    "   Miller-Rabin.                                            (12)",
    "",
    "2. Describe the RSA cryptosystem. With p = 61 and q = 53 and e = 17,",
    "   compute the public and private keys and encrypt the message m = 65. (12)",
    "",
    "3. What is the Chinese Remainder Theorem? Show how RSA decryption is",
    "   speeded up with CRT and estimate the speed-up.              (12)",
    "",
    "4. Explain the ElGamal digital signature scheme: key generation,",
    "   signing and verification. Why must the random value k never be",
    "   reused for two different messages?                         (12)",
    "",
    "5. Compare AES and DES. Why is a hybrid system (AES for the data,",
    "   RSA for the key) used in practice instead of RSA alone?     (12)",
    "",
    "6. What properties must a cryptographic hash function such as",
    "   SHA-256 have? How does a hash help detect a tampered exam paper? (12)",
    "",
  ].join("\n");
  const LAB_PAPER = "CSE 446 — Practice question paper\n\n" +
    "1. What is the Miller-Rabin primality test?                    (10)\n" +
    "2. Why does a small RSA modulus fall to factoring?             (10)\n";

  /* ---------------- copy / download helpers ---------------- */

  const copyStore = new Map();
  let copySeq = 0;
  const COPY_SVG = '<svg viewBox="0 0 24 24" width="15" height="15">' +
    '<rect x="9" y="9" width="11" height="11" rx="2" fill="none" ' +
    'stroke="currentColor" stroke-width="1.8"/><path d="M5 15V6a2 2 0 0 1 ' +
    '2-2h9" fill="none" stroke="currentColor" stroke-width="1.8"/></svg>';
  function copyBtn(fullText, title) {
    const id = "cp" + (++copySeq);
    copyStore.set(id, fullText);
    return '<button type="button" class="icon-btn" data-copy="' + id +
      '" title="' + esc(title || "Copy") + '" aria-label="' +
      esc(title || "Copy") + '">' + COPY_SVG + "</button>";
  }
  const downloadStore = new Map();
  let dlSeq = 0;
  function downloadBtn(filename, text, label) {
    const id = "dl" + (++dlSeq);
    downloadStore.set(id, { filename: filename, text: text });
    return '<button type="button" class="btn small" data-download="' + id +
      '">' + esc(label || "Download paper") + "</button>";
  }
  document.addEventListener("click", async (e) => {
    const cb = e.target.closest("[data-copy]");
    const ct = e.target.closest("[data-copy-target]");
    const db = e.target.closest("[data-download]");
    if (cb || ct) {
      const btn = cb || ct;
      const text = cb ? copyStore.get(cb.dataset.copy)
        : ($(ct.dataset.copyTarget) || {}).textContent || "";
      try {
        await navigator.clipboard.writeText(text);
        btn.classList.add("copied");
        setTimeout(() => btn.classList.remove("copied"), 1200);
      } catch (err) { /* clipboard unavailable — value stays selectable */ }
    }
    if (db) {
      const item = downloadStore.get(db.dataset.download);
      if (item) {
        const blob = new Blob([item.text], { type: "text/plain" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = item.filename;
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 4000);
      }
    }
  });

  /* ---------------- session / sidebar user / flash ---------------- */

  function currentUser() {
    const username = STORE.getSession();
    if (!username) return null;
    return STORE.findUser(STORE.loadStore(), username);
  }

  function roleNote(user) {
    return user.is_test_controller
      ? "Exam Controller — small training key (48-bit)" : user.role;
  }

  function renderTopbar() {
    const box = $("side-user");
    if (!box) return;
    const user = currentUser();
    if (user) {
      box.innerHTML = '<div class="who-name">' + esc(user.name) + "</div>" +
        '<div class="who-role">' + esc(roleNote(user)) + "</div>" +
        '<button type="button" class="btn-mini" id="logout-link">' +
        "Log out</button>";
      $("logout-link").addEventListener("click", onLogout);
    } else {
      box.innerHTML = '<div class="who-role">Not signed in</div>';
    }
  }

  function onLogout() {
    STORE.setSession(null);
    clearFlash();
    renderLogin();
    renderAccounts();
    showView("view-accounts");
  }

  function flash(msg) {
    $("flash-area").innerHTML =
      '<div class="flash">' + esc(msg) + "</div>";
    window.scrollTo(0, 0);
  }
  function clearFlash() { $("flash-area").innerHTML = ""; }

  /* ---------------- progress (sidebar, from real state) ---------------- */

  const VERIFY_FLAG = "secureexam_stage_verified_v1";
  let activeStage = null;

  function refreshPipeline() {
    const store = STORE.loadStore();
    const done = {
      register: store.users.length > 0,
      upload: store.papers.length > 0,
      verify: !!localStorage.getItem(VERIFY_FLAG),
      attack: (store.attacks || []).length > 0,
    };
    document.querySelectorAll("#side-progress li").forEach((li) => {
      const st = li.dataset.stage;
      li.classList.toggle("done", !!done[st]);
      li.classList.toggle("active", activeStage === st && !done[st]);
    });
  }

  const VIEW_STAGE = {
    "view-accounts": "register", "view-teacher": "upload",
    "view-controller": "verify", "view-open": "verify",
    "view-attacker": "attack",
  };
  const VIEW_NAV = {
    "view-accounts": "accounts", "view-teacher": "send",
    "view-controller": "received", "view-open": "received",
    "view-attacker": "attacker", "view-labs": "labs",
  };

  function showView(id) {
    document.body.classList.remove("show-activity");
    document.querySelectorAll(".view").forEach((v) =>
      v.classList.add("hidden"));
    $(id).classList.remove("hidden");
    activeStage = id === "view-accounts" && flowStage
      ? flowStage : (VIEW_STAGE[id] || null);
    document.querySelectorAll(".side-nav [data-view]").forEach((b) =>
      b.classList.toggle("active", b.dataset.view === VIEW_NAV[id]));
    renderTopbar();
    refreshPipeline();
    window.scrollTo(0, 0);
  }

  function goDashboard() {
    const user = currentUser();
    if (!user) { showView("view-accounts"); renderLogin(); return; }
    if (user.role === "Teacher") { showView("view-teacher"); renderTeacher(); }
    else if (user.role === "Exam Controller") {
      showView("view-controller"); renderController();
    } else { showView("view-attacker"); renderAttacker(); }
  }

  /* ---------------- Web Worker plumbing ----------------
   * The worker source is the crypto module files + worker.js, fetched
   * and inlined into a Blob, so the worker runs exactly the code the
   * page itself uses. Jobs are queued: only one runs at a time.
   * Stopping a job terminates the worker (a busy worker cannot read a
   * "stop" message); the next job rebuilds it. */

  let workerObj = null;
  let workerFailed = false;
  let jobSeq = 0;
  const pending = new Map();
  let progressHandler = null;

  async function buildWorker() {
    const files = ["bigmath.js", "miller_rabin.js", "rsa_core.js",
      "elgamal.js", "aes_wrap.js", "attacker.js", "worker.js"];
    const parts = [];
    for (const f of files) {
      const resp = await fetch("js/" + f);
      if (!resp.ok) throw new Error("cannot load js/" + f);
      parts.push(await resp.text());
    }
    const blob = new Blob([parts.join("\n;\n")], { type: "text/javascript" });
    const w = new Worker(URL.createObjectURL(blob));
    w.onmessage = (ev) => {
      const msg = ev.data;
      if (msg.type === "attack_progress" || msg.type === "keygen_progress") {
        if (progressHandler) progressHandler(msg);
        return;
      }
      const entry = pending.get(msg.jobId);
      if (!entry) return;
      pending.delete(msg.jobId);
      if (msg.type === "error") entry.reject(new Error(msg.message));
      else entry.resolve(msg);
    };
    w.onerror = () => { workerFailed = true; };
    return w;
  }

  async function runWorkerJob(message, onProgress) {
    if (workerFailed) throw new Error("worker unavailable");
    if (!workerObj) workerObj = await buildWorker();
    const jobId = ++jobSeq;
    progressHandler = onProgress || null;
    try {
      return await new Promise((resolve, reject) => {
        pending.set(jobId, { resolve, reject });
        workerObj.postMessage(Object.assign({}, message, { jobId }));
      });
    } finally {
      progressHandler = null;
    }
  }

  /* Terminate the worker mid-job (the Stop button). Pending promises
   * reject with err.userStopped = true; last progress values are kept
   * by the caller. The next job transparently rebuilds the worker. */
  function stopWorkerJob() {
    if (!workerObj) return;
    workerObj.terminate();
    workerObj = null;
    for (const entry of pending.values()) {
      const err = new Error("stopped by user");
      err.userStopped = true;
      entry.reject(err);
    }
    pending.clear();
  }

  /* Key generation: Worker if possible, main-thread fallback otherwise.
   * onProgress (optional) receives {candidatesRejected} updates.
   * The returned candidate counts are exact: the generator's hook fires
   * once per rejected candidate, and each accepted prime adds one. */
  async function generateKeys(weak, isTeacher, onProgress) {
    try {
      const res = await runWorkerJob(
        { type: "keygen", weak: weak, isTeacher: isTeacher }, onProgress);
      return res;
    } catch (e) {
      if (e.userStopped) throw e;
      let rejected = 0;
      let lastYield = 0;
      const countingHook = async () => {
        rejected += 1;
        if (onProgress) onProgress({ candidatesRejected: rejected });
        const t = performance.now();
        if (t - lastYield >= 50) { lastYield = t; await nextFrame(); }
      };
      const t0 = performance.now();
      const rsa = weak
        ? await RSA.generateKeypair({ primeBits: 24, yieldHook: countingHook })
        : await RSA.generateKeypair({ bits: 2048, yieldHook: countingHook });
      const rsaTime = (performance.now() - t0) / 1000;
      const rsaCandidates = rejected + 2;
      let elg = null, elgamalTime = null, elgamalCandidates = null;
      if (isTeacher) {
        rejected = 0;
        const t1 = performance.now();
        elg = await ELG.generateKeypair(512, countingHook);
        elgamalTime = (performance.now() - t1) / 1000;
        elgamalCandidates = rejected + 1;
      }
      return {
        rsaPublic: STORE.intsToStrs(rsa.publicKey),
        rsaPrivate: STORE.intsToStrs(rsa.privateKey),
        elgamalPublic: elg ? STORE.intsToStrs(elg.publicKey) : null,
        elgamalPrivate: elg ? STORE.intsToStrs(elg.privateKey) : null,
        rsaTime: rsaTime,
        elgamalTime: elgamalTime,
        rsaCandidatesTested: rsaCandidates,
        elgamalCandidatesTested: elgamalCandidates,
      };
    }
  }

  /* ---------------- password hashing (mirrors Python) ---------------- */
  async function hashPassword(password, saltHex) {
    const saltBytes = BM.hexToBytes(saltHex);
    const pwBytes = new TextEncoder().encode(password);
    const both = new Uint8Array(saltBytes.length + pwBytes.length);
    both.set(saltBytes, 0);
    both.set(pwBytes, saltBytes.length);
    return BM.bytesToHex(await AES.sha256(both));
  }

  /* Create one account with real key generation. Used by the New
   * account form and by the full-flow run. Returns {user, keys}. */
  async function createAccount(name, role, password, weak, onProgress) {
    const keys = await generateKeys(weak, role === "Teacher", onProgress);
    const store = STORE.loadStore();
    const username = STORE.slugify(name, store);
    const salt = BM.bytesToHex(BM.randomBytes(16));
    const user = {
      username: username,
      name: name,
      role: role,
      is_test_controller: Boolean(weak && role === "Exam Controller"),
      salt: salt,
      pw_hash: await hashPassword(password, salt),
      rsa_public: keys.rsaPublic,
      rsa_bits: BM.bitLength(BigInt(keys.rsaPublic.n)),
      elgamal_public: keys.elgamalPublic,
      created_at: new Date().toISOString(),
    };
    store.users.push(user);
    STORE.saveStore(store);
    STORE.savePrivate(username, {
      rsa_private: keys.rsaPrivate,
      elgamal_private: keys.elgamalPrivate,
    });
    if (INS) {
      const primeBits = weak ? 24 : 1024;
      INS.add("keygen_rsa",
        "Generating RSA key for " + esc(name) + ": tested " +
        fmtInt(keys.rsaCandidatesTested) + " candidates, 2 primes found " +
        "(" + fmtInt(primeBits) + "-bit each), modulus " + user.rsa_bits +
        " bits, in " + keys.rsaTime.toFixed(2) + " s",
        { full: "n = " + keys.rsaPublic.n + "\ne = " + keys.rsaPublic.e });
      if (role === "Teacher" && keys.elgamalPublic) {
        INS.add("keygen_elgamal",
          "ElGamal key pair for " + esc(name) + ": 512-bit prime found " +
          "after " + fmtInt(keys.elgamalCandidatesTested) +
          " candidates, in " + keys.elgamalTime.toFixed(2) + " s",
          { full: "p = " + keys.elgamalPublic.p +
            "\ng = " + keys.elgamalPublic.g +
            "\ny = " + keys.elgamalPublic.y });
      }
      INS.add("account",
        "Account created: " + esc(name) + " — " + esc(roleNote(user)) +
        ". Public key stored; private key kept with the account.");
    }
    return { user: user, keys: keys };
  }

  /* ---------------- Screen 1: Register ---------------- */

  async function onRegister(ev) {
    ev.preventDefault();
    clearFlash();
    const name = $("reg-name").value.trim();
    const role = $("reg-role").value;
    const password = $("reg-password").value;
    const weak = $("reg-weak").checked; // small training key option
    if (!name || !password) {
      flash("Please enter a full name and a password.");
      return;
    }
    const btn = $("reg-submit");
    btn.disabled = true;
    $("key-result").classList.add("hidden");
    const prog = $("reg-progress");
    prog.classList.remove("hidden");
    const progText = $("reg-progress-text");
    const t0 = performance.now();
    progText.textContent = weak
      ? "Generating keys…"
      : "Generating keys… RSA key pair with Miller–Rabin primes " +
        "(a 2048-bit key can take a few seconds).";
    const onProgress = (msg) => {
      progText.textContent = "Generating keys… testing prime candidates — " +
        fmtInt(msg.candidatesRejected) + " rejected so far · " +
        ((performance.now() - t0) / 1000).toFixed(1) + " s";
    };
    try {
      const made = await createAccount(name, role, password, weak, onProgress);
      const user = made.user, keys = made.keys;
      STORE.setSession(user.username);

      let html = '<h2 style="margin-top:0;">Account created for ' +
        esc(name) + " (" + esc(role) + ")</h2>";
      html += '<div class="check"><span class="mark">&#10003;</span><span>' +
        "RSA key pair generated (primes checked with Miller–Rabin) — " +
        "modulus n is " + user.rsa_bits + " bits" +
        (weak ? " (small training key)" : "") +
        ", generated in " + keys.rsaTime.toFixed(2) + " s · " +
        fmtInt(keys.rsaCandidatesTested) + " candidates tested</span></div>";
      if (role === "Teacher") {
        html += '<div class="check"><span class="mark">&#10003;</span><span>' +
          "ElGamal key pair generated for signing — generated in " +
          keys.elgamalTime.toFixed(2) + " s · " +
          fmtInt(keys.elgamalCandidatesTested) +
          " candidates tested</span></div>";
      }
      html += '<button class="btn primary" id="key-result-go">' +
        "Go to my screen</button>";
      const box = $("key-result");
      box.innerHTML = html;
      box.classList.remove("hidden");
      $("key-result-go").addEventListener("click", goDashboard);
      renderTopbar();
      renderAccounts();
      refreshPipeline();
    } catch (err) {
      flash("Key generation failed: " + err.message);
    } finally {
      btn.disabled = false;
      prog.classList.add("hidden");
    }
  }

  /* ---------------- Login ---------------- */

  function renderLogin() {
    const store = STORE.loadStore();
    const sel = $("login-username");
    sel.innerHTML = store.users.map((u) =>
      '<option value="' + esc(u.username) + '">' + esc(u.name) + " — " +
      esc(roleNote(u)) + "</option>").join("");
    $("login-empty").classList.toggle("hidden", store.users.length > 0);
  }

  /* The accounts register: every account in this browser, with the
   * key it holds and when it was created. */
  function renderAccounts() {
    const box = $("accounts-list");
    if (!box) return;
    const store = STORE.loadStore();
    if (store.users.length === 0) {
      box.innerHTML = '<p class="note">No accounts yet. Accounts you ' +
        "create will be listed here.</p>";
      return;
    }
    let html = '<div class="table-scroll"><table><tr><th>Name</th>' +
      "<th>Role</th><th>RSA modulus</th><th>Registered</th></tr>";
    for (const u of store.users) {
      html += "<tr><td>" + esc(u.name) + "</td><td>" + esc(roleNote(u)) +
        "</td><td>" + u.rsa_bits + " bits</td><td>" +
        esc(fmtWhen(u.created_at)) + "</td></tr>";
    }
    html += "</table></div>";
    box.innerHTML = html;
  }

  async function onLogin(ev) {
    ev.preventDefault();
    clearFlash();
    const store = STORE.loadStore();
    const username = $("login-username").value;
    const password = $("login-password").value;
    const user = STORE.findUser(store, username);
    if (user && user.pw_hash === await hashPassword(password, user.salt)) {
      STORE.setSession(username);
      if (INS) {
        INS.add("session", "Signed in as " + esc(user.name) + " — " +
          esc(roleNote(user)) + ".");
      }
      goDashboard();
    } else {
      flash("Wrong password for that account.");
    }
  }

  /* ---------------- Teacher: send a paper ---------------- */

  let builtinChosen = false;

  function renderTeacher() {
    const store = STORE.loadStore();
    const receivers = store.users.filter((u) => u.role === "Exam Controller");
    $("receiver").innerHTML = receivers.map((r) =>
      '<option value="' + esc(r.username) + '">' + esc(r.name) +
      (r.is_test_controller ? " (small training key, 48-bit)" : "") +
      "</option>").join("");
    $("teacher-empty").classList.toggle("hidden", receivers.length > 0);
  }

  function stepRow(label, value, ms, fullValue) {
    let html = '<div class="check"><span class="mark">&#10003;</span><span>' +
      esc(label) + '<br><span class="val">' + esc(value) + " · " +
      ms.toFixed(1) + " ms</span></span>";
    if (fullValue) html += copyBtn(fullValue, "Copy full value");
    return html + "</div>";
  }

  /* The real upload pipeline, shared by the Send screen and the
   * full-flow run. addStep(html) is awaited after each step so every
   * value appears on screen as it is computed; each step is also
   * written to the inspector. Returns the paper. */
  async function performUpload(user, receiver, plain, filename, addStep) {
    // Step 1: SHA-256 hash of the plain paper
    let t0 = performance.now();
    const digest = await AES.sha256(plain);
    const hashHex = BM.bytesToHex(digest);
    await addStep(stepRow("SHA-256 hash computed", trunc(hashHex, 24, 8),
      performance.now() - t0, hashHex));
    if (INS) {
      INS.add("hash", "SHA-256 of " + esc(filename) + " = " +
        monoSpan(trunc(hashHex, 20, 8)) + " (256-bit fingerprint)",
        { full: hashHex });
    }

    // Step 2: ElGamal signature on the hash
    t0 = performance.now();
    const teacherPriv = STORE.loadPrivate(user.username);
    const elgPriv = STORE.strsToInts(teacherPriv.elgamal_private);
    const hashInt = BM.bytesToBigInt(digest);
    const sig = ELG.sign(hashInt, elgPriv);
    const r = sig[0], s = sig[1];
    await addStep(stepRow("Hash signed with ElGamal",
      "(r, s) = (" + trunc(r, 14, 6) + ", " + trunc(s, 14, 6) + ")",
      performance.now() - t0, "r = " + r + "\ns = " + s));
    if (INS) {
      INS.add("sign", "ElGamal signature created by " + esc(user.name) +
        ": r = " + monoSpan(trunc(String(r), 16, 6)) + ", s = " +
        monoSpan(trunc(String(s), 16, 6)),
        { full: "r = " + r + "\ns = " + s });
    }

    // Step 3: AES encryption with a fresh random key
    t0 = performance.now();
    const aesKey = AES.newKey();
    const iv = AES.newIv();
    const ciphertext = await AES.encrypt(plain, aesKey, iv);
    await addStep(stepRow("Paper encrypted with AES",
      "fresh random 16-byte key, AES-128-CBC", performance.now() - t0));
    if (INS) {
      INS.add("aes", "AES-128 encrypted " + fmtInt(plain.length) +
        " bytes → " + fmtInt(ciphertext.length) + " bytes (CBC, IV " +
        monoSpan(trunc(BM.bytesToHex(iv), 8, 0)) + ")",
        { full: "IV = " + BM.bytesToHex(iv) +
          "\nAES key = " + BM.bytesToHex(aesKey) +
          "\nCiphertext (first 64 bytes) = " +
          BM.bytesToHex(ciphertext.slice(0, 64)) + "…" });
    }

    // Step 4: RSA-encrypt the AES key with the controller's public key
    t0 = performance.now();
    const recvPub = STORE.strsToInts(receiver.rsa_public);
    const blockSize = receiver.is_test_controller
      ? 4 // small 48-bit n -> four 4-byte blocks
      : RSA.blockSizeFor(recvPub.n, aesKey.length);
    const encKeyBlocks = RSA.wrapKey(aesKey, recvPub, blockSize);
    await addStep(stepRow("AES key encrypted with RSA",
      "controller's public key · " + encKeyBlocks.length +
      " block(s) of " + blockSize + " byte(s)", performance.now() - t0));
    if (INS) {
      INS.add("wrap", "AES key wrapped with RSA (" +
        encKeyBlocks.length + " block" +
        (encKeyBlocks.length === 1 ? "" : "s") + ") using " +
        esc(receiver.name) + "'s public key",
        { full: encKeyBlocks.map((b) => String(b)).join("\n") });
    }

    // Store ONLY the encrypted paper (as hex, in the public store)
    const store = STORE.loadStore();
    const paper = {
      id: BM.bytesToHex(BM.randomBytes(6)),
      filename: filename,
      sender: user.username, sender_name: user.name,
      receiver: receiver.username, receiver_name: receiver.name,
      enc_paper_hex: BM.bytesToHex(ciphertext),
      iv_hex: BM.bytesToHex(iv),
      enc_key_blocks: encKeyBlocks.map((b) => String(b)),
      block_size: blockSize,
      sha256: hashHex,
      signature: { r: String(r), s: String(s) },
      tampered_copy: false,
      created_at: new Date().toISOString(),
    };
    store.papers.push(paper);
    STORE.saveStore(store);
    if (INS) {
      INS.add("paper_stored", "Sealed paper stored for " +
        esc(receiver.name) + ": " + esc(filename) + " (" +
        fmtSize(ciphertext.length) + " of ciphertext, id " +
        paper.id.slice(0, 6) + ")");
    }
    refreshPipeline();
    return paper;
  }

  async function onUpload(ev) {
    ev.preventDefault();
    clearFlash();
    const user = currentUser();
    const store = STORE.loadStore();
    const receiver = STORE.findUser(store, $("receiver").value);
    const file = $("paper").files[0];
    if (!receiver) {
      flash("No Exam Controller account yet — create one under Accounts.");
      return;
    }
    if (!file && !builtinChosen) {
      flash("Please pick a question paper file, or send the office paper.");
      return;
    }
    const btn = $("upload-submit");
    btn.disabled = true;
    const plain = file
      ? new Uint8Array(await file.arrayBuffer())
      : new TextEncoder().encode(BUILTIN_PAPER);
    const filename = file ? file.name : BUILTIN_PAPER_NAME;
    const resultBox = $("upload-result");
    resultBox.classList.remove("hidden");
    resultBox.innerHTML = '<h2 style="margin-top:0;">Uploaded: ' +
      esc(filename) + " → " + esc(receiver.name) + "</h2>";
    const addStep = async (html) => {
      resultBox.insertAdjacentHTML("beforeend", html);
      await nextFrame();
    };
    try {
      await performUpload(user, receiver, plain, filename, addStep);
      resultBox.insertAdjacentHTML("beforeend",
        '<p style="margin:10px 0 0;"><b>Uploaded. Only the encrypted ' +
        "paper is stored.</b></p>");
    } catch (err) {
      flash("Upload failed: " + err.message);
    } finally {
      btn.disabled = false;
    }
  }

  /* ---------------- Controller: received papers ----------------
   * verifyPaper decrypts and checks one paper. When logIt is set
   * (a person opening the paper, or the full-flow run), each step is
   * also written to the inspector; the received-papers list calls it
   * without logging so the inspector is not flooded with repeats. */
  async function verifyPaper(paper, controllerUser, logIt) {
    const steps = [];
    const priv = STORE.loadPrivate(controllerUser.username);
    const rsaPriv = STORE.strsToInts(priv.rsa_private);
    const ciphertext = BM.hexToBytes(paper.enc_paper_hex);
    const iv = BM.hexToBytes(paper.iv_hex);
    const blocks = paper.enc_key_blocks.map((b) => BigInt(b));
    let plain;
    try {
      const aesKey = RSA.unwrapKey(blocks, rsaPriv, 16, paper.block_size, true);
      steps.push({ label: "AES key decrypted with RSA (using CRT)", ok: true });
      if (INS && logIt) {
        INS.add("unwrap", "AES key decrypted with RSA (CRT) for " +
          esc(paper.filename) + " by " + esc(controllerUser.name),
          { full: "AES key = " + BM.bytesToHex(aesKey) });
      }
      plain = await AES.decrypt(ciphertext, aesKey, iv);
      steps.push({ label: "Paper decrypted with AES", ok: true });
      if (INS && logIt) {
        INS.add("decrypt", "Paper decrypted with AES: " +
          fmtInt(ciphertext.length) + " bytes → " + fmtInt(plain.length) +
          " bytes");
      }
    } catch (e) {
      steps.push({
        label: "Decryption failed - the stored paper could not be opened",
        ok: false,
      });
      if (INS && logIt) {
        INS.add("refused", "Opening " + esc(paper.filename) +
          " refused: the sealed paper could not be decrypted at all.");
      }
      localStorage.setItem(VERIFY_FLAG, "1");
      return { status: "Tampered", steps: steps, plain: null };
    }
    const store = STORE.loadStore();
    const teacher = STORE.findUser(store, paper.sender);
    const digest = await AES.sha256(plain);
    const recomputed = BM.bytesToHex(digest);
    const hashOk = recomputed === paper.sha256;
    if (INS && logIt) {
      INS.add("hash_check", "Hash check on " + esc(paper.filename) +
        ": recomputed " + monoSpan(trunc(recomputed, 20, 8)) +
        (hashOk ? " — matches the signed fingerprint"
                : " — does NOT match the signed fingerprint"),
        { full: "Recomputed: " + recomputed +
          "\nSigned:     " + paper.sha256 });
    }
    let sigOk = false;
    if (teacher && teacher.elgamal_public) {
      const elgPub = STORE.strsToInts(teacher.elgamal_public);
      const hashInt = BM.bytesToBigInt(digest);
      sigOk = ELG.verify(hashInt, BigInt(paper.signature.r),
        BigInt(paper.signature.s), elgPub);
    }
    if (INS && logIt) {
      INS.add("sig_check", "Signature check on " + esc(paper.filename) +
        ": " + (sigOk
          ? "ElGamal signature is valid — sent by " + esc(paper.sender_name)
          : "ElGamal signature is NOT valid"),
        { full: "r = " + paper.signature.r + "\ns = " + paper.signature.s });
    }
    localStorage.setItem(VERIFY_FLAG, "1");
    if (hashOk && sigOk) {
      steps.push({
        label: "Hash matches and ElGamal signature is valid", ok: true,
      });
      return { status: "Verified", steps: steps, plain: plain };
    }
    steps.push({ label: "Hash or ElGamal signature check FAILED", ok: false });
    if (INS && logIt) {
      INS.add("refused", "Opening " + esc(paper.filename) +
        " refused: a check failed, so the paper stays closed.");
    }
    return { status: "Tampered", steps: steps, plain: null };
  }

  async function renderController() {
    const user = currentUser();
    const store = STORE.loadStore();
    const rows = [];
    for (const paper of store.papers) {
      if (paper.receiver !== user.username) continue;
      const v = await verifyPaper(paper, user, false);
      rows.push({ paper: paper, status: v.status });
    }
    if (rows.length === 0) {
      $("controller-rows").innerHTML =
        '<p class="note">No papers yet. Papers sent to you will appear here.</p>';
      refreshPipeline();
      return;
    }
    let html = '<div class="table-scroll"><table><tr><th>Paper</th>' +
      "<th>Size (sealed)</th><th>From</th><th>Sent</th><th>Status</th>" +
      "<th></th><th></th></tr>";
    for (const row of rows) {
      const status = row.status === "Verified"
        ? '<span class="status ok">Verified</span>'
        : '<span class="status bad">Tampered</span>';
      html += "<tr><td>" + esc(row.paper.filename) + '<br><span class="note">id ' +
        esc(row.paper.id.slice(0, 6)) + "</span></td><td>" +
        fmtSize(row.paper.enc_paper_hex.length / 2) + "</td><td>" +
        esc(row.paper.sender_name) + "</td><td>" +
        esc(fmtWhen(row.paper.created_at)) + "</td><td>" + status + "</td>" +
        '<td><button class="btn small primary" data-open="' +
        esc(row.paper.id) + '">Open &amp; verify</button></td>' +
        '<td><button class="btn small danger" data-tamper="' +
        esc(row.paper.id) + '">Make a tampered copy</button></td></tr>';
    }
    html += "</table></div>";
    $("controller-rows").innerHTML = html;
    document.querySelectorAll("[data-open]").forEach((b) =>
      b.addEventListener("click", () => openPaperView(b.dataset.open)));
    document.querySelectorAll("[data-tamper]").forEach((b) =>
      b.addEventListener("click", () => makeTamperedCopyUI(b.dataset.tamper)));
    refreshPipeline();
  }

  async function openPaperView(paperId) {
    clearFlash();
    const user = currentUser();
    const store = STORE.loadStore();
    const paper = store.papers.find((p) => p.id === paperId);
    if (!paper || paper.receiver !== user.username) {
      flash("Paper not found.");
      showView("view-controller");
      renderController();
      return;
    }
    const v = await verifyPaper(paper, user, true);
    const badge = v.status === "Verified"
      ? '<span class="status ok">Verified</span>'
      : '<span class="status bad">Tampered</span>';
    let html = '<div class="sec-label">Exam Controller</div>' +
      "<h1>Opening " + esc(paper.filename) + "</h1>" +
      '<p class="lede">From ' + esc(paper.sender_name) + " · sent " +
      esc(fmtWhen(paper.created_at)) + " · " + badge + "</p>" +
      "<div>";
    for (const step of v.steps) {
      html += '<div class="check' + (step.ok ? "" : " fail") + '">' +
        '<span class="mark">' + (step.ok ? "&#10003;" : "&#10007;") +
        "</span><span>" + esc(step.label) + "</span></div>";
    }
    if (v.status === "Verified") {
      const content = new TextDecoder("utf-8").decode(v.plain);
      html += "<h2>Open paper</h2>" +
        '<pre class="paper" id="paper-content">' + esc(content) + "</pre>" +
        downloadBtn(paper.filename, content, "Download this paper");
    } else {
      html += '<p style="color:#B03A2E; font-weight:600;">This paper is ' +
        "marked Tampered and will not be opened.</p>";
    }
    html += '<p><button class="btn small" id="open-back">Back to received ' +
      "papers</button></p></div>";
    $("open-body").innerHTML = html;
    showView("view-open");
    $("open-back").addEventListener("click", () => {
      showView("view-controller");
      renderController();
    });
  }

  /* Copy a stored paper and flip ONE byte in the copy, so a genuine
   * refusal can be seen. The original is untouched. Returns the copy. */
  function createTamperedCopy(paper) {
    const data = BM.hexToBytes(paper.enc_paper_hex);
    const mid = Math.floor(data.length / 2);
    data[mid] ^= 0xFF; // flip one byte in the COPY
    const store = STORE.loadStore();
    const copy = Object.assign({}, paper, {
      id: BM.bytesToHex(BM.randomBytes(6)),
      enc_paper_hex: BM.bytesToHex(data),
      filename: paper.filename + " (tampered copy)",
      tampered_copy: true,
      created_at: new Date().toISOString(),
    });
    store.papers.push(copy);
    STORE.saveStore(store);
    if (INS) {
      INS.add("tampered", "Tampered copy made of " + esc(paper.filename) +
        ": byte " + fmtInt(mid + 1) + " of " + fmtInt(data.length) +
        " changed in the copy. The original is untouched.");
    }
    return copy;
  }

  function makeTamperedCopyUI(paperId) {
    clearFlash();
    const user = currentUser();
    const store = STORE.loadStore();
    const paper = store.papers.find((p) => p.id === paperId);
    if (!paper || paper.receiver !== user.username) {
      flash("Paper not found.");
      return;
    }
    createTamperedCopy(paper);
    flash("A copy with one changed byte was created. Open it to see it refused.");
    renderController();
  }

  /* ---------------- live attack runner (shared) ----------------
   * Runs the trial-division attack with a ticking counter, elapsed
   * timer, progress bar toward sqrt(n) and a Stop button. Uses the
   * Worker (stopped by terminating it) or the main-thread fallback
   * (stopped via the attacker's shouldStop option). Resolves with the
   * worker-shaped result, or {stopped:true, divisions, factorElapsed}
   * carrying the last values the attacker actually reported. */
  function makeLivePanel(container) {
    container.classList.remove("hidden");
    container.innerHTML =
      '<div class="live-nums">' +
      '<div class="live-num"><span>Divisions tried</span><b data-lv="div">0</b></div>' +
      '<div class="live-num"><span>Elapsed</span><b data-lv="time">0.0 s</b></div>' +
      '<div class="live-num"><span>Target</span><b data-lv="target">—</b></div>' +
      "</div>" +
      '<div class="bar"><div data-lv="bar"></div></div>' +
      '<p class="note" data-lv="note"></p>' +
      '<button type="button" class="btn small danger" data-lv="stop">Stop the attack</button>';
    const q = (k) => container.querySelector('[data-lv="' + k + '"]');
    return {
      container: container,
      divEl: q("div"), timeEl: q("time"), targetEl: q("target"),
      barEl: q("bar"), noteEl: q("note"), stopBtn: q("stop"),
      _timer: null,
      start(nBits) {
        this.targetEl.textContent = "√n ≈ 2^" + Math.floor(nBits / 2);
        this.noteEl.textContent = "Trial division tests odd divisors up to " +
          "√n — the bar shows progress toward √n (about 2^" +
          Math.floor(nBits / 2) + " divisions for a " + nBits + "-bit n).";
        const t0 = performance.now();
        this._timer = setInterval(() => {
          this.timeEl.textContent =
            ((performance.now() - t0) / 1000).toFixed(1) + " s";
        }, 100);
      },
      update(divisions, nBits) {
        this.divEl.textContent = fmtInt(divisions);
        const total = Math.pow(2, nBits / 2 - 1); // odd divisors up to sqrt(n)
        const pct = isFinite(total)
          ? Math.min(100, (divisions / total) * 100) : 0;
        this.barEl.style.width = pct + "%";
      },
      finish() {
        if (this._timer) clearInterval(this._timer);
        this.stopBtn.disabled = true;
      },
      hide() {
        if (this._timer) clearInterval(this._timer);
        this.container.classList.add("hidden");
        this.container.innerHTML = "";
      },
    };
  }

  async function runAttackLive(params, panel) {
    const n = params.n;
    const nBits = BM.bitLength(n);
    panel.start(nBits);
    let lastDivisions = 0;
    let stopRequested = false;
    const t0 = performance.now();
    const pageElapsed = () => (performance.now() - t0) / 1000;
    panel.stopBtn.addEventListener("click", () => {
      stopRequested = true;
      stopWorkerJob(); // no-op on the fallback path
    });
    // The attack also streams into the inspector: one live entry,
    // updated as divisions accumulate, then a closing entry.
    let insLast = 0;
    const insProgress = (divisions) => {
      if (!INS) return;
      const now = performance.now();
      if (now - insLast < 400) return;
      insLast = now;
      INS.updateLive("attack_start",
        "Attack running on a " + nBits + "-bit modulus: " +
        fmtInt(divisions) + " divisions tried…");
    };
    const insFinish = (res) => {
      if (!INS) return;
      INS.endLive();
      if (res.stopped) {
        INS.add("attack_stopped", "Attack stopped after " +
          fmtInt(res.divisions) + " divisions (" +
          res.factorElapsed.toFixed(1) + " s). n was not factored.");
      } else if (res.factored) {
        INS.add("attack_found",
          "Attack: p found after " + fmtInt(res.divisions) +
          " divisions — p = " + monoSpan(trunc(String(res.p), 24, 8)) +
          ", q = " + monoSpan(trunc(String(res.q), 24, 8)) +
          ". The private key and the paper's key follow from these.",
          { full: "p = " + res.p + "\nq = " + res.q +
            "\nd = " + res.d + "\nAES key = " + res.aesKeyHex });
      } else {
        INS.add("attack_fail",
          "Attack: " + fmtInt(res.divisions) + " divisions in " +
          res.factorElapsed.toFixed(1) + " s — the " + nBits +
          "-bit modulus was not factored.");
      }
    };
    if (INS) {
      INS.updateLive("attack_start",
        "Attack started on a " + nBits + "-bit modulus " +
        "(n = " + monoSpan(trunc(n.toString(16), 24, 8)) + ", e = " +
        params.e + "): trial division up to √n…",
        { full: "n = " + n + "\ne = " + params.e });
    }
    try {
      const out = await runWorkerJob({
        type: "attack",
        n: String(n),
        e: String(params.e),
        blocks: params.blocks.map((b) => String(b)),
        blockSize: params.blockSize,
        encPaperHex: params.encPaperHex,
        ivHex: params.ivHex,
      }, (msg) => {
        lastDivisions = msg.divisions;
        panel.update(msg.divisions, nBits);
        insProgress(msg.divisions);
      });
      panel.finish();
      insFinish(out.result);
      return out.result;
    } catch (e) {
      if (e.userStopped || stopRequested) {
        panel.finish();
        const stoppedRes = {
          stopped: true, divisions: lastDivisions,
          factorElapsed: pageElapsed(), nBits: nBits,
        };
        insFinish(stoppedRes);
        return stoppedRes;
      }
      // Fallback: same attack on the main thread.
      const res = await ATK.attackPaper(
        n, params.e, params.blocks, params.blockSize,
        BM.hexToBytes(params.encPaperHex), BM.hexToBytes(params.ivHex),
        {
          timeLimit: 60.0,
          shouldStop: () => stopRequested,
          yieldHook: async (divisions) => {
            lastDivisions = divisions;
            panel.update(divisions, nBits);
            insProgress(divisions);
            await nextFrame();
          },
        });
      panel.finish();
      if (res.stoppedBy === "user") {
        const stoppedRes = {
          stopped: true, divisions: res.divisions,
          factorElapsed: res.factorElapsed, nBits: nBits,
        };
        insFinish(stoppedRes);
        return stoppedRes;
      }
      const fullRes = {
        nBits: res.nBits, e: String(res.e), factored: res.factored,
        divisions: res.divisions, factorElapsed: res.factorElapsed,
        stoppedBy: res.stoppedBy, sqrtNEstimate: res.sqrtNEstimate,
        p: res.p !== undefined && res.p !== null ? String(res.p) : null,
        q: res.q !== undefined && res.q !== null ? String(res.q) : null,
        phi: res.phi !== undefined && res.phi !== null ? String(res.phi) : null,
        d: res.d !== undefined && res.d !== null ? String(res.d) : null,
        aesKeyHex: res.aesKeyHex || null,
        recoveredPaper: res.recoveredPaper || null,
      };
      insFinish(fullRes);
      return fullRes;
    }
  }

  function stoppedHtml(res) {
    return '<div class="result-box">' +
      '<h2 style="margin-top:0;">Attack stopped by you</h2>' +
      "<p>Stopped after " + res.factorElapsed.toFixed(1) + " s and " +
      fmtInt(res.divisions) + " divisions. No factor was found in that " +
      "time, and a stopped attack is not added to the results table.</p></div>";
  }

  /* ---------------- Screen 4: Attacker ---------------- */

  let lastAttackResult = null;
  let flowTestPaperId = null;

  function renderAttacker() {
    const store = STORE.loadStore();
    const sel = $("atk-paper");
    const prev = sel.value;
    sel.innerHTML = store.papers.map((p) =>
      '<option value="' + esc(p.id) + '">' + esc(p.filename) +
      " — sent to " + esc(p.receiver_name) + "</option>").join("");
    if (flowTestPaperId && store.papers.some((p) => p.id === flowTestPaperId)) {
      sel.value = flowTestPaperId;
    } else if (prev && store.papers.some((p) => p.id === prev)) {
      sel.value = prev;
    }
    $("atk-empty").classList.toggle("hidden", store.papers.length > 0);
    renderAttackerDetail();
    renderAttackHistory();
  }

  function selectedPaper() {
    const store = STORE.loadStore();
    const pid = $("atk-paper").value;
    return store.papers.find((p) => p.id === pid) || store.papers[0] || null;
  }

  function renderAttackerDetail() {
    const store = STORE.loadStore();
    const paper = selectedPaper();
    const box = $("atk-detail");
    if (!paper) { box.innerHTML = ""; return; }
    const receiver = STORE.findUser(store, paper.receiver);
    const encHex = paper.enc_paper_hex;
    const nHex = receiver
      ? BigInt(receiver.rsa_public.n).toString(16) : "";
    let html = "<h2>Intercepted: " + esc(paper.filename) + "</h2>" +
      '<div class="table-scroll"><table>';
    html += '<tr><th style="width:210px;">Encrypted paper</th><td class="mono">' +
      esc(trunc(encHex, 72, 24)) + '<br><span class="note">(' +
      (encHex.length / 2) + " bytes of ciphertext, AES-128-CBC; IV sent " +
      "with it: " + esc(paper.iv_hex) + " — the IV travels with the " +
      "ciphertext and is not a secret)</span></td></tr>";
    html += '<tr><th>Encrypted AES key</th><td class="mono">' +
      paper.enc_key_blocks.map((b) => esc(trunc(b, 28, 10))).join(", ") +
      '<br><span class="note">(' + paper.enc_key_blocks.length +
      " RSA block(s), " + paper.block_size + "-byte blocks)</span></td></tr>";
    html += '<tr><th>Controller public key</th><td class="mono">n (' +
      (receiver ? receiver.rsa_bits : 0) + " bits) = " +
      esc(trunc(nHex, 64, 20)) + ", e = " +
      (receiver ? receiver.rsa_public.e : "") + "</td></tr>";
    html += "</table></div>";
    html += '<button class="btn" id="atk-break">Try to break</button>';
    box.innerHTML = html;
    $("atk-break").addEventListener("click", () => runAttack(paper.id));
    if (lastAttackResult && lastAttackResult.paper_id === paper.id) {
      renderAttackResult(lastAttackResult);
    } else {
      $("atk-result").innerHTML = "";
    }
  }

  function renderAttackResult(res) {
    const box = $("atk-result");
    let html = '<div class="result-box' + (res.factored ? " bad" : "") +
      '" id="attack-result">';
    html += '<h2 style="margin-top:0;">Attack on ' + esc(res.target_name) +
      "'s key (" + res.nBits + "-bit n)</h2>";
    if (res.factored) {
      html += '<div class="check"><span class="mark">&#10003;</span><span>' +
        "<b>n factored by trial division</b> in " +
        res.factorElapsed.toFixed(3) + " s (" + fmtInt(res.divisions) +
        " divisions tried)</span></div>";
      html += '<div class="table-scroll"><table>' +
        '<tr><th style="width:150px;">p</th><td class="mono">' +
        esc(res.p) + "</td></tr>" +
        '<tr><th>q</th><td class="mono">' + esc(res.q) + "</td></tr>" +
        '<tr><th>&phi;(n)</th><td class="mono">' + esc(res.phi) + "</td></tr>" +
        '<tr><th>d</th><td class="mono">' + esc(res.d) + "</td></tr>" +
        '<tr><th>Recovered AES key</th><td class="mono">' +
        esc(res.aesKeyHex) + "</td><td>" +
        copyBtn(res.aesKeyHex, "Copy AES key") + "</td></tr></table></div>";
      html += "<h2>Recovered paper</h2>" +
        '<pre class="paper" id="recovered-paper">' +
        esc(res.recoveredPaper) + "</pre>" +
        downloadBtn("recovered_paper.txt", res.recoveredPaper,
          "Download recovered paper");
      html += '<p><span class="status bad">Target key BROKEN</span></p>';
    } else {
      html += '<div class="check fail"><span class="mark">&#10007;</span>' +
        "<span><b>n was NOT factored.</b> Trial division stopped after " +
        res.factorElapsed.toFixed(1) + " s (" + fmtInt(res.divisions) +
        " divisions tried, hard stop at 60 s).</span></div>";
      html += '<p class="note">Full attack estimate for this ' + res.nBits +
        "-bit modulus: " + esc(res.sqrtNEstimate) + " — not possible in " +
        "practice, so the AES key and the paper stay safe.</p>";
      html += '<p><span class="status ok">Target key SECURE</span></p>';
    }
    html += "</div>";
    box.innerHTML = html;
  }

  function renderAttackHistory() {
    const store = STORE.loadStore();
    const box = $("atk-history");
    if (!store.attacks || store.attacks.length === 0) {
      box.innerHTML = "";
      return;
    }
    let html = "<h2>Attack results so far</h2>" +
      '<div class="table-scroll"><table>' +
      "<tr><th>Target key</th><th>n size</th><th>Factored?</th>" +
      "<th>Result</th></tr>";
    for (const a of store.attacks) {
      html += "<tr><td>" + esc(a.target_name) + "</td><td>" + a.n_bits +
        " bits</td><td>" +
        (a.factored ? "Yes, in " + Number(a.elapsed).toFixed(2) + " s"
                    : "No, stopped at 60 s") +
        "</td><td>" +
        (a.factored ? '<span class="status bad">Broken</span>'
                    : '<span class="status ok">Secure</span>') +
        "</td></tr>";
    }
    html += "</table></div>";
    box.innerHTML = html;
  }

  async function runAttack(paperId) {
    clearFlash();
    const store = STORE.loadStore();
    const paper = store.papers.find((p) => p.id === paperId);
    if (!paper) { flash("Paper not found."); return; }
    const receiver = STORE.findUser(store, paper.receiver);
    const btn = $("atk-break");
    btn.disabled = true;
    $("atk-result").innerHTML = "";
    const panel = makeLivePanel($("atk-live"));
    const res = await runAttackLive({
      n: BigInt(receiver.rsa_public.n),
      e: BigInt(receiver.rsa_public.e),
      blocks: paper.enc_key_blocks.map((b) => BigInt(b)),
      blockSize: paper.block_size,
      encPaperHex: paper.enc_paper_hex,
      ivHex: paper.iv_hex,
    }, panel);
    panel.hide();
    btn.disabled = false;
    if (res.stopped) {
      $("atk-result").innerHTML = stoppedHtml(res);
      return;
    }
    res.target_name = receiver.name;
    res.paper_id = paperId;
    lastAttackResult = res;
    const store2 = STORE.loadStore();
    store2.attacks = store2.attacks || [];
    store2.attacks.push({
      target_name: receiver.name,
      n_bits: res.nBits,
      factored: res.factored,
      divisions: res.divisions,
      elapsed: res.factorElapsed,
      result: res.factored ? "Broken" : "Secure",
    });
    STORE.saveStore(store2);
    renderAttackResult(res);
    renderAttackHistory();
    refreshPipeline();
  }

  /* ---------------- Run the full flow ----------------
   * One run through the whole system with realistic office accounts.
   * Every step uses the same code paths as the manual screens, and
   * every value is computed as the run proceeds. */

  const FLOW_PW = "secure1234";
  let flowStage = null;
  let flowRunning = false;

  function flowHead(title, stage) {
    flowStage = stage || flowStage;
    activeStage = flowStage;
    refreshPipeline();
    const h = document.createElement("div");
    h.className = "flow-stage";
    h.textContent = title;
    $("flow-log").appendChild(h);
  }
  function flowLine(html, isCheck, ok) {
    const d = document.createElement("div");
    if (isCheck) {
      d.className = "check" + (ok === false ? " fail" : "");
      d.innerHTML = '<span class="mark">' +
        (ok === false ? "&#10007;" : "&#10003;") + "</span><span>" +
        html + "</span>";
    } else {
      d.className = "step-line";
      d.innerHTML = html;
    }
    $("flow-log").appendChild(d);
    return d;
  }

  async function flowAccount(name, role, weak) {
    const status = flowLine("Creating the account for <b>" + esc(name) +
      "</b> (" + esc(role) + ") — generating keys…");
    const t0 = performance.now();
    const onProgress = (msg) => {
      status.innerHTML = "Creating the account for <b>" + esc(name) +
        "</b> (" + esc(role) + ") — testing prime candidates, " +
        fmtInt(msg.candidatesRejected) + " rejected so far · " +
        ((performance.now() - t0) / 1000).toFixed(1) + " s";
    };
    const made = await createAccount(name, role, FLOW_PW, weak, onProgress);
    const k = made.keys;
    status.remove();
    flowLine("<b>" + esc(name) + "</b> — RSA key pair generated (" +
      made.user.rsa_bits + " bits, " + k.rsaTime.toFixed(2) + " s, " +
      fmtInt(k.rsaCandidatesTested) + " candidates tested)" +
      (role === "Teacher"
        ? "; ElGamal key pair generated (" + k.elgamalTime.toFixed(2) +
          " s, " + fmtInt(k.elgamalCandidatesTested) + " candidates tested)"
        : ""), true);
    return made.user;
  }

  async function runFullFlow() {
    if (flowRunning) return;
    flowRunning = true;
    clearFlash();
    const btn = $("flow-run");
    btn.disabled = true;
    $("flow-finish").classList.add("hidden");
    $("flow-log").innerHTML = "";
    $("flow-status").textContent = "Running — every value below is computed as it happens.";
    try {
      // Stage 1 — Accounts (real key generation for all four accounts)
      flowHead("Creating the accounts", "register");
      const teacher = await flowAccount("Dr. Farhana Rahman", "Teacher", false);
      const controller = await flowAccount("Tanvir Hasan", "Exam Controller", false);
      const training = await flowAccount("Imran Kabir", "Exam Controller", true);
      const attacker = await flowAccount("Arif Chowdhury", "Attacker", false);

      // Stage 2 — Send the office paper to both controllers
      flowHead("Sending the paper", "upload");
      const plain = new TextEncoder().encode(BUILTIN_PAPER);
      const addStep = async (html) => { flowLine(html); await nextFrame(); };
      flowLine("Dr. Farhana Rahman sends <b>" + BUILTIN_PAPER_NAME +
        "</b> to Tanvir Hasan:");
      const paperReal = await performUpload(teacher, controller, plain,
        BUILTIN_PAPER_NAME, addStep);
      flowLine("Only the sealed paper is stored.", true);
      flowLine("Dr. Farhana Rahman sends the same paper to Imran Kabir " +
        "(small training key):");
      const paperTraining = await performUpload(teacher, training, plain,
        BUILTIN_PAPER_NAME, addStep);
      flowLine("Only the sealed paper is stored.", true);

      // Stage 3 — The controller opens and checks; then a tampered copy
      flowHead("Opening and checking", "verify");
      STORE.setSession(controller.username);
      let v = await verifyPaper(paperReal, controller, true);
      for (const s of v.steps) flowLine(esc(s.label), true, s.ok);
      flowLine("Standing: <b>Verified</b> — the paper opens.", true);
      const copy = createTamperedCopy(paperReal);
      flowLine("A copy of the stored paper was made and one byte in " +
        "the copy was changed.");
      v = await verifyPaper(copy, controller, true);
      for (const s of v.steps) flowLine(esc(s.label), true, s.ok);
      flowLine("Standing: <b>Tampered</b> — the paper is refused and " +
        "never opened.", true, false);

      // Stage 4 — Hand over to the Attacker
      flowHead("The Attacker", "attack");
      STORE.setSession(attacker.username);
      flowTestPaperId = paperTraining.id;
      flowLine("Signed in as <b>Arif Chowdhury</b> (Attacker). The paper " +
        "sent to Imran Kabir — the controller with the small training " +
        "key — is selected on the Attacker screen.");
      $("flow-status").textContent =
        "The run is complete — everything above really happened, in this browser.";
      $("flow-finish").classList.remove("hidden");
      renderTopbar();
      renderAccounts();
      refreshPipeline();
    } catch (err) {
      flash("The run stopped: " + err.message);
      $("flow-status").textContent = "The run stopped — see the message above.";
    } finally {
      btn.disabled = false;
      flowRunning = false;
    }
  }

  /* ---------------- Hash Lab ---------------- */

  let hlTimer = null;
  async function hlCompute(text) {
    const d = await AES.sha256(new TextEncoder().encode(text));
    return BM.bytesToHex(d);
  }
  async function hlUpdate() {
    $("hl-hash").textContent = await hlCompute($("hl-input").value);
  }
  function hlHighlight(a, b) {
    let outA = "", outB = "", diffChars = 0;
    for (let i = 0; i < a.length; i++) {
      const cls = a[i] === b[i] ? "same" : "diff";
      if (a[i] !== b[i]) diffChars++;
      outA += '<span class="' + cls + '">' + a[i] + "</span>";
      outB += '<span class="' + cls + '">' + b[i] + "</span>";
    }
    return { outA: outA, outB: outB, diffChars: diffChars };
  }
  async function hlChangeOne() {
    const input = $("hl-input");
    const text = input.value;
    if (!text) { flash("Type some text in the Hash Lab first."); return; }
    const before = await hlCompute(text);
    const oldChar = text[0];
    const newChar = oldChar === "A" ? "B" : "A";
    const newText = newChar + text.slice(1);
    const after = await hlCompute(newText);
    input.value = newText;
    $("hl-hash").textContent = after;
    const hl = hlHighlight(before, after);
    $("hl-a").innerHTML = hl.outA;
    $("hl-b").innerHTML = hl.outB;
    const ba = BM.hexToBytes(before), bb = BM.hexToBytes(after);
    let diffBits = 0;
    for (let i = 0; i < ba.length; i++) {
      let x = ba[i] ^ bb[i];
      while (x) { diffBits += x & 1; x >>= 1; }
    }
    $("hl-diff-line").textContent =
      "Character 1 changed: '" + oldChar + "' → '" + newChar + "'. " +
      hl.diffChars + " of 64 hex characters differ · " + diffBits +
      " of 256 bits differ. That is the avalanche effect.";
    $("hl-compare").classList.remove("hidden");
    if (INS) {
      INS.add("lab_hash", "In the lab, one character changed ('" +
        oldChar + "' → '" + newChar + "'): " + hl.diffChars +
        " of 64 fingerprint characters and " + diffBits +
        " of 256 bits changed with it.",
        { full: "Before: " + before + "\nAfter:  " + after });
    }
  }

  /* ---------------- RSA Lab ---------------- */

  let rlKey = null;   // {publicKey, privateKey} built from the inputs
  let rlC = null;     // ciphertext integer from the last encryption
  let rlM = null;     // message integer from the last encryption

  function rlParse(id) {
    const raw = $(id).value.trim();
    if (!/^-?\d+$/.test(raw)) return null;
    return BigInt(raw);
  }
  function rlValidate() {
    const msgs = [];
    const p = rlParse("rl-p"), q = rlParse("rl-q"), e = rlParse("rl-e");
    const say = (ok, text) => msgs.push({ ok: ok, text: text });
    if (p === null) say(false, "p must be a whole number.");
    else if (p.toString().length > 40) say(false, "p is too large for this lab (max 40 digits).");
    else if (p < 2n || !MR.isProbablePrime(p)) say(false, "p = " + p + " is not prime — Miller–Rabin rejects it.");
    else say(true, "p = " + p + " is prime (Miller–Rabin, 40 rounds).");
    if (q === null) say(false, "q must be a whole number.");
    else if (q.toString().length > 40) say(false, "q is too large for this lab (max 40 digits).");
    else if (q < 2n || !MR.isProbablePrime(q)) say(false, "q = " + q + " is not prime — Miller–Rabin rejects it.");
    else say(true, "q = " + q + " is prime (Miller–Rabin, 40 rounds).");
    let phi = null;
    if (p !== null && q !== null) {
      if (p === q) say(false, "p and q must be different primes.");
      else phi = (p - 1n) * (q - 1n);
    }
    if (e === null) say(false, "e must be a whole number.");
    else if (e <= 1n) say(false, "e must be greater than 1.");
    else if (phi !== null) {
      const g = BM.gcd(e, phi);
      if (g !== 1n) {
        say(false, "gcd(e, φ(n)) = " + g + " ≠ 1 — d does not exist. Choose another e.");
      } else {
        say(true, "gcd(e, φ(n)) = 1 — the private exponent d exists.");
      }
    }
    const allOk = msgs.length > 0 && msgs.every((m) => m.ok) &&
      p !== null && q !== null && e !== null && phi !== null;
    return { msgs: msgs, ok: allOk, p: p, q: q, e: e, phi: phi };
  }
  function rlRenderMsgs() {
    const v = rlValidate();
    $("rl-msgs").innerHTML = v.msgs.map((m) =>
      '<div class="' + (m.ok ? "ok-line" : "err-line") + '">' +
      (m.ok ? "✓ " : "✗ ") + esc(m.text) + "</div>").join("");
    return v;
  }
  function rlComputeKeys() {
    const v = rlRenderMsgs();
    rlKey = null; rlC = null; rlM = null;
    $("rl-c-out").innerHTML = "";
    $("rl-crt-out").innerHTML = "";
    if (!v.ok) {
      $("rl-keys").innerHTML = "";
      $("rl-crypt").classList.add("hidden");
      return;
    }
    const n = v.p * v.q;
    const d = BM.modInverse(v.e, v.phi);
    const dp = d % (v.p - 1n), dq = d % (v.q - 1n);
    const qInv = BM.modInverse(v.q, v.p);
    rlKey = {
      publicKey: { n: n, e: v.e },
      privateKey: { n: n, e: v.e, d: d, p: v.p, q: v.q, dp: dp, dq: dq, qInv: qInv },
    };
    $("rl-keys").innerHTML =
      '<div class="step-line">n = p · q = ' + v.p + " · " + v.q +
      ' = <b class="mono">' + n + '</b></div>' +
      '<div class="step-line">φ(n) = (p − 1)(q − 1) = <b class="mono">' +
      v.phi + '</b></div>' +
      '<div class="step-line">d = e<sup>−1</sup> mod φ(n) = <b class="mono">' +
      d + '</b> — check: e · d mod φ(n) = ' + ((v.e * d) % v.phi) + "</div>" +
      '<div class="step-line">CRT values: d<sub>P</sub> = d mod (p − 1) = ' +
      dp + " · d<sub>Q</sub> = d mod (q − 1) = " + dq +
      " · q<sub>inv</sub> = q<sup>−1</sup> mod p = " + qInv + "</div>";
    $("rl-crypt").classList.remove("hidden");
  }
  function rlEncrypt() {
    $("rl-m-msgs").innerHTML = "";
    if (!rlKey) {
      $("rl-m-msgs").innerHTML =
        '<div class="err-line">✗ Compute the keys first.</div>';
      return;
    }
    const m = rlParse("rl-m");
    if (m === null) {
      $("rl-m-msgs").innerHTML =
        '<div class="err-line">✗ m must be a whole number.</div>';
      return;
    }
    if (m < 0n || m >= rlKey.publicKey.n) {
      $("rl-m-msgs").innerHTML = '<div class="err-line">✗ m must satisfy ' +
        "0 ≤ m &lt; n — here n = " + rlKey.publicKey.n + ", so m = " + m +
        " is out of range.</div>";
      return;
    }
    rlM = m;
    rlC = RSA.encryptInt(m, rlKey.publicKey);
    $("rl-c-out").innerHTML =
      '<div class="step-line">c = m<sup>e</sup> mod n = ' + m + "<sup>" +
      rlKey.publicKey.e + '</sup> mod ' + rlKey.publicKey.n +
      ' = <b class="mono">' + rlC + "</b></div>";
    $("rl-crt-out").innerHTML = "";
  }
  function rlDecrypt() {
    if (!rlKey || rlC === null) {
      $("rl-crt-out").innerHTML =
        '<div class="err-line">✗ Encrypt a message first.</div>';
      return;
    }
    const priv = rlKey.privateKey;
    const m1 = BM.modPow(rlC, priv.dp, priv.p);
    const m2 = BM.modPow(rlC, priv.dq, priv.q);
    const h = ((priv.qInv * (m1 - m2)) % priv.p + priv.p) % priv.p;
    const m = m2 + h * priv.q;
    const viaModule = RSA.decryptIntCrt(rlC, priv);
    if (INS) {
      INS.add("rsa_lab", "In the lab, your key (n = " + priv.n +
        ") decrypted c = " + rlC + " by CRT: m₁ = " + m1 + ", m₂ = " +
        m2 + ", h = " + h + ", giving m = " + m + ".");
    }
    $("rl-crt-out").innerHTML =
      '<div class="step-line">m<sub>1</sub> = c<sup>dP</sup> mod p = <b class="mono">' + m1 + "</b></div>" +
      '<div class="step-line">m<sub>2</sub> = c<sup>dQ</sup> mod q = <b class="mono">' + m2 + "</b></div>" +
      '<div class="step-line">h = q<sub>inv</sub> · (m<sub>1</sub> − m<sub>2</sub>) mod p = <b class="mono">' + h + "</b></div>" +
      '<div class="step-line">m = m<sub>2</sub> + h · q = <b class="mono">' + m + "</b>" +
      (m === rlM && viaModule === m
        ? ' — <span style="color:#0E7A5F;font-weight:700;">matches the original message.</span>'
        : ' — <span style="color:#B03A2E;font-weight:700;">does NOT match.</span>') +
      "</div>";
  }

  /* ---------------- Attack Lab ---------------- */

  let alState = null;      // weak-key lab target
  let alRealState = null;  // 2048-bit lab target

  async function alGenerate() {
    const bits = parseInt($("al-bits").value, 10);
    const primeBits = bits / 2;
    const btn = $("al-gen");
    btn.disabled = true;
    $("al-result").innerHTML = "";
    $("al-status").innerHTML =
      '<p class="note"><span class="spinner"></span>Generating a ' + bits +
      "-bit RSA key (two " + primeBits + "-bit Miller–Rabin primes)…</p>";
    try {
      let rejected = 0;
      const kp = await RSA.generateKeypair({
        primeBits: primeBits,
        yieldHook: async () => { rejected += 1; },
      });
      if (INS) {
        INS.add("keygen_rsa",
          "Small key made in the lab: tested " + fmtInt(rejected + 2) +
          " candidates, 2 primes found (" + primeBits +
          "-bit each), modulus " + BM.bitLength(kp.publicKey.n) + " bits",
          { full: "n = " + kp.publicKey.n + "\ne = " + kp.publicKey.e });
      }
      const aesKey = AES.newKey();
      const iv = AES.newIv();
      const plain = new TextEncoder().encode(LAB_PAPER);
      const ct = await AES.encrypt(plain, aesKey, iv);
      const blockSize = RSA.blockSizeFor(kp.publicKey.n, aesKey.length);
      const blocks = RSA.wrapKey(aesKey, kp.publicKey, blockSize);
      const nBits = BM.bitLength(kp.publicKey.n);
      alState = {
        n: kp.publicKey.n, e: kp.publicKey.e, blocks: blocks,
        blockSize: blockSize, encHex: BM.bytesToHex(ct),
        ivHex: BM.bytesToHex(iv),
      };
      $("al-status").innerHTML =
        '<div class="step-line">Key ready: n is <b>' + nBits +
        ' bits</b> · n = <span class="mono">' +
        esc(trunc(kp.publicKey.n.toString(16), 40, 12)) +
        '</span></div>' +
        '<div class="step-line">A fresh AES key was wrapped as ' +
        blocks.length + " RSA block(s) of " + blockSize +
        ' byte(s), and a paper was sealed with it (' + ct.length +
        " bytes of ciphertext).</div>" +
        '<button class="btn small danger" id="al-run" type="button">' +
        "Run the attack on this key</button>";
      $("al-run").addEventListener("click", alRun);
    } catch (err) {
      $("al-status").innerHTML =
        '<p class="note">Generation failed: ' + esc(err.message) + "</p>";
    } finally {
      btn.disabled = false;
    }
  }

  function alResultHtml(res, filename) {
    let html = '<div class="result-box bad">' +
      '<h2 style="margin-top:0;">Key BROKEN — factored in ' +
      res.factorElapsed.toFixed(3) + " s (" + fmtInt(res.divisions) +
      " divisions)</h2>" +
      '<div class="table-scroll"><table>' +
      '<tr><th style="width:150px;">p</th><td class="mono">' + esc(res.p) + "</td></tr>" +
      '<tr><th>q</th><td class="mono">' + esc(res.q) + "</td></tr>" +
      '<tr><th>&phi;(n)</th><td class="mono">' + esc(res.phi) + "</td></tr>" +
      '<tr><th>d</th><td class="mono">' + esc(res.d) + "</td></tr>" +
      '<tr><th>Recovered AES key</th><td class="mono">' + esc(res.aesKeyHex) +
      "</td><td>" + copyBtn(res.aesKeyHex, "Copy AES key") + "</td></tr>" +
      "</table></div>" +
      "<h2>Recovered paper</h2>" +
      '<pre class="paper">' + esc(res.recoveredPaper) + "</pre>" +
      downloadBtn(filename, res.recoveredPaper, "Download recovered paper") +
      "</div>";
    return html;
  }

  async function alRun() {
    if (!alState) return;
    const btn = $("al-run");
    btn.disabled = true;
    $("al-result").innerHTML = "";
    const panel = makeLivePanel($("al-live"));
    const res = await runAttackLive({
      n: alState.n, e: alState.e, blocks: alState.blocks,
      blockSize: alState.blockSize, encPaperHex: alState.encHex,
      ivHex: alState.ivHex,
    }, panel);
    panel.hide();
    btn.disabled = false;
    if (res.stopped) {
      $("al-result").innerHTML = stoppedHtml(res);
    } else if (res.factored) {
      $("al-result").innerHTML = alResultHtml(res, "attack_lab_recovered_paper.txt");
    } else {
      $("al-result").innerHTML =
        '<div class="result-box"><h2 style="margin-top:0;">Not factored</h2>' +
        "<p>Trial division ran out of room without finding a factor (" +
        fmtInt(res.divisions) + " divisions, stopped by: " +
        esc(res.stoppedBy) + ").</p></div>";
    }
  }

  async function alRealRun() {
    const btn = $("al-real-run");
    btn.disabled = true;
    $("al-real-result").innerHTML =
      '<p class="note"><span class="spinner"></span><span id="al-real-gen">' +
      "Generating a real 2048-bit RSA key…</span></p>";
    try {
      const genEl = $("al-real-gen");
      const t0 = performance.now();
      const keys = await generateKeys(false, false, (msg) => {
        genEl.textContent = "Generating a real 2048-bit RSA key — testing " +
          "prime candidates, " + fmtInt(msg.candidatesRejected) +
          " rejected so far · " +
          ((performance.now() - t0) / 1000).toFixed(1) + " s";
      });
      const pub = STORE.strsToInts(keys.rsaPublic);
      const aesKey = AES.newKey();
      const iv = AES.newIv();
      const ct = await AES.encrypt(
        new TextEncoder().encode(LAB_PAPER), aesKey, iv);
      const blockSize = RSA.blockSizeFor(pub.n, aesKey.length);
      const blocks = RSA.wrapKey(aesKey, pub, blockSize);
      alRealState = {
        n: pub.n, e: pub.e, blocks: blocks, blockSize: blockSize,
        encHex: BM.bytesToHex(ct), ivHex: BM.bytesToHex(iv),
      };
      $("al-real-result").innerHTML =
        '<div class="step-line">Real key generated in ' +
        keys.rsaTime.toFixed(2) + " s (" +
        fmtInt(keys.rsaCandidatesTested) +
        " candidates tested). Attacking it now — full 60 seconds:</div>";
      const panel = makeLivePanel($("al-real-live"));
      const res = await runAttackLive({
        n: alRealState.n, e: alRealState.e, blocks: alRealState.blocks,
        blockSize: alRealState.blockSize, encPaperHex: alRealState.encHex,
        ivHex: alRealState.ivHex,
      }, panel);
      panel.hide();
      if (res.stopped) {
        $("al-real-result").innerHTML = stoppedHtml(res);
      } else if (res.factored) {
        $("al-real-result").innerHTML = alResultHtml(res, "attack_lab_recovered_paper.txt");
      } else {
        $("al-real-result").innerHTML =
          '<div class="result-box"><h2 style="margin-top:0;">Real key SECURE</h2>' +
          "<p>n was NOT factored in " + res.factorElapsed.toFixed(1) +
          " s (" + fmtInt(res.divisions) + " divisions tried, hard stop " +
          "at 60 s). Full attack estimate: " + esc(res.sqrtNEstimate) +
          ".</p></div>";
      }
    } catch (err) {
      $("al-real-result").innerHTML =
        '<p class="note">Failed: ' + esc(err.message) + "</p>";
    } finally {
      btn.disabled = false;
    }
  }

  /* ---------------- navigation ---------------- */

  function gotoLab(which) {
    showView("view-labs");
    const card = $("lab-" + which);
    if (card) {
      card.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  /* Sidebar routing. Send / Received / Attacker belong to the signed-in
   * account's role; without the right account the visitor lands on
   * Accounts with one line saying what is needed. */
  function navTo(target) {
    clearFlash();
    const user = currentUser();
    if (target === "accounts") { showView("view-accounts"); return; }
    if (target === "labs") { showView("view-labs"); return; }
    if (target === "activity") {
      document.body.classList.add("show-activity");
      document.querySelectorAll(".side-nav [data-view]").forEach((b) =>
        b.classList.toggle("active", b.dataset.view === "activity"));
      const log = $("inspector-log");
      if (log) log.scrollTop = log.scrollHeight;
      return;
    }
    if (!user) {
      showView("view-accounts");
      flash("Sign in first — or run the full flow above and everything is set up for you.");
      return;
    }
    if (target === "send") {
      if (user.role === "Teacher") {
        showView("view-teacher"); renderTeacher();
      } else {
        showView("view-accounts");
        flash("You are signed in as " + user.name + " (" + roleNote(user) +
          "). Only a Teacher account can send papers.");
      }
    } else if (target === "received") {
      if (user.role === "Exam Controller") {
        showView("view-controller"); renderController();
      } else {
        showView("view-accounts");
        flash("You are signed in as " + user.name + " (" + roleNote(user) +
          "). Received papers belong to an Exam Controller account.");
      }
    } else if (target === "attacker") {
      if (user.role === "Attacker") {
        showView("view-attacker"); renderAttacker();
      } else {
        showView("view-accounts");
        flash("You are signed in as " + user.name + " (" + roleNote(user) +
          "). The Attacker screen belongs to an Attacker account.");
      }
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    // forms
    $("register-form").addEventListener("submit", onRegister);
    $("login-form").addEventListener("submit", onLogin);
    $("upload-form").addEventListener("submit", onUpload);
    $("atk-paper").addEventListener("change", renderAttackerDetail);
    $("use-builtin").addEventListener("click", () => {
      builtinChosen = true;
      $("paper").value = "";
      $("builtin-chosen").textContent =
        " — " + BUILTIN_PAPER_NAME + " will be sent.";
    });
    $("paper").addEventListener("change", () => {
      if ($("paper").files[0]) {
        builtinChosen = false;
        $("builtin-chosen").textContent = "";
      }
    });

    // sidebar
    document.querySelectorAll(".side-nav [data-view]").forEach((el) =>
      el.addEventListener("click", (e) => {
        e.preventDefault();
        navTo(el.dataset.view);
      }));

    // full flow
    $("flow-run").addEventListener("click", runFullFlow);
    $("flow-to-attacker").addEventListener("click", () => {
      clearFlash();
      goDashboard(); // the session is the Attacker from the run
    });

    // labs
    let hlDebounce = null;
    $("hl-input").addEventListener("input", () => {
      clearTimeout(hlDebounce);
      hlDebounce = setTimeout(hlUpdate, 120);
    });
    $("hl-change").addEventListener("click", hlChangeOne);
    ["rl-p", "rl-q", "rl-e"].forEach((id) =>
      $(id).addEventListener("input", rlRenderMsgs));
    $("rl-compute").addEventListener("click", rlComputeKeys);
    $("rl-encrypt").addEventListener("click", rlEncrypt);
    $("rl-decrypt").addEventListener("click", rlDecrypt);
    $("al-gen").addEventListener("click", alGenerate);
    $("al-real-run").addEventListener("click", alRealRun);

    // first paint
    renderLogin();
    renderAccounts();
    hlUpdate();
    rlRenderMsgs();
    if (currentUser()) goDashboard();
    else showView("view-accounts");
  });
})();
