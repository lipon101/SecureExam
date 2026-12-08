/* app.js — SecureExam web edition.
 *
 * Screens: Home, Guided demo, Labs (Hash / RSA / Attack), Register
 * (Screen 1), Teacher upload (Screen 2), Controller received/open
 * (Screen 3) and Attacker (Screen 4). The two slow jobs — RSA-2048 key
 * generation and the 60-second trial-division attack — run in a Web
 * Worker built from the same crypto module files, so the page never
 * freezes; if a Worker cannot be started (e.g. some file:// setups),
 * the same functions run on the main thread with repaint yields.
 * Every value displayed is computed live by the crypto modules.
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

  const SAMPLE_PAPER_NAME = "CSE446_Final_Paper.txt";
  const SAMPLE_PAPER = [
    "CSE 446 - Introduction to Cryptography",
    "Final Examination - Sample Question Paper",
    "Time: 3 hours        Full marks: 60",
    "",
    "Answer any five questions.",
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
  const LAB_PAPER = "CSE 446 - Attack Lab question paper\n\n" +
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

  /* ---------------- session / topbar / flash ---------------- */

  function currentUser() {
    const username = STORE.getSession();
    if (!username) return null;
    return STORE.findUser(STORE.loadStore(), username);
  }

  function renderTopbar() {
    const user = currentUser();
    if (user) {
      $("topbar").classList.remove("hidden");
      $("who").innerHTML = "Signed in as <b>" + esc(user.name) + "</b> · " +
        esc(user.role) +
        (user.is_test_controller ? " (Test Controller, weak key)" : "");
    } else {
      $("topbar").classList.add("hidden");
    }
    const dash = $("home-dashboard");
    if (dash) dash.classList.toggle("hidden", !user);
    const loginBtn = $("home-login");
    if (loginBtn) loginBtn.classList.toggle("hidden", !!user);
  }

  function flash(msg) {
    $("flash-area").innerHTML =
      '<div class="flash">' + esc(msg) + "</div>";
    window.scrollTo(0, 0);
  }
  function clearFlash() { $("flash-area").innerHTML = ""; }

  /* ---------------- pipeline ---------------- */

  const VERIFY_FLAG = "secureexam_stage_verified_v1";
  let activeStage = null;
  const STAGE_NUM = { register: "1", upload: "2", verify: "3", attack: "4" };
  const CHECK_SVG = '<svg viewBox="0 0 24 24" width="14" height="14">' +
    '<path d="M4 12.5l5 5L20 6.5" fill="none" stroke="currentColor" ' +
    'stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg>';

  function refreshPipeline() {
    const store = STORE.loadStore();
    const done = {
      register: store.users.length > 0,
      upload: store.papers.length > 0,
      verify: !!localStorage.getItem(VERIFY_FLAG),
      attack: (store.attacks || []).length > 0,
    };
    document.querySelectorAll("#pipeline li").forEach((li) => {
      const st = li.dataset.stage;
      li.classList.toggle("done", !!done[st]);
      li.classList.toggle("active", activeStage === st && !done[st]);
      li.querySelector(".pnode").innerHTML =
        done[st] ? CHECK_SVG : STAGE_NUM[st];
    });
  }

  const VIEW_STAGE = {
    "view-register": "register", "view-teacher": "upload",
    "view-controller": "verify", "view-open": "verify",
    "view-attacker": "attack",
  };
  const VIEW_NAV = {
    "view-home": "home", "view-demo": "demo", "view-labs": "labs",
    "view-login": "screens", "view-register": "screens",
    "view-teacher": "screens", "view-controller": "screens",
    "view-open": "screens", "view-attacker": "screens",
  };

  function showView(id) {
    document.querySelectorAll(".view").forEach((v) =>
      v.classList.add("hidden"));
    $(id).classList.remove("hidden");
    activeStage = id === "view-demo" ? demoStage : (VIEW_STAGE[id] || null);
    document.querySelectorAll(".nav-link").forEach((b) =>
      b.classList.toggle("active", b.dataset.nav === VIEW_NAV[id]));
    renderTopbar();
    refreshPipeline();
    window.scrollTo(0, 0);
  }

  function goDashboard() {
    const user = currentUser();
    if (!user) { showView("view-login"); renderLogin(); return; }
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

  /* Create one account with real key generation. Used by the Register
   * screen and by the guided demo. Returns {user, keys}. */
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
    };
    store.users.push(user);
    STORE.saveStore(store);
    STORE.savePrivate(username, {
      rsa_private: keys.rsaPrivate,
      elgamal_private: keys.elgamalPrivate,
    });
    return { user: user, keys: keys };
  }

  /* ---------------- Screen 1: Register ---------------- */

  async function onRegister(ev) {
    ev.preventDefault();
    clearFlash();
    const name = $("reg-name").value.trim();
    const role = $("reg-role").value;
    const password = $("reg-password").value;
    const weak = $("reg-weak").checked; // Test Controller option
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
        (weak ? " (WEAK test key)" : "") +
        ", generated in " + keys.rsaTime.toFixed(2) + " s · " +
        fmtInt(keys.rsaCandidatesTested) + " candidates tested</span></div>";
      if (role === "Teacher") {
        html += '<div class="check"><span class="mark">&#10003;</span><span>' +
          "ElGamal key pair generated for signing — generated in " +
          keys.elgamalTime.toFixed(2) + " s · " +
          fmtInt(keys.elgamalCandidatesTested) +
          " candidates tested</span></div>";
      }
      html += '<button class="btn teal" id="key-result-go">' +
        "Go to my screen</button>";
      const box = $("key-result");
      box.innerHTML = html;
      box.classList.remove("hidden");
      $("key-result-go").addEventListener("click", goDashboard);
      renderTopbar();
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
      esc(u.role) +
      (u.is_test_controller ? " (Test Controller, weak key)" : "") +
      "</option>").join("");
    $("login-empty").classList.toggle("hidden", store.users.length > 0);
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
      goDashboard();
    } else {
      flash("Wrong username or password.");
    }
  }

  /* ---------------- Screen 2: Teacher upload ---------------- */

  let sampleChosen = false;

  function renderTeacher() {
    const store = STORE.loadStore();
    const receivers = store.users.filter((u) => u.role === "Exam Controller");
    $("receiver").innerHTML = receivers.map((r) =>
      '<option value="' + esc(r.username) + '">' + esc(r.name) +
      (r.is_test_controller ? " (Test Controller — weak 48-bit key)" : "") +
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

  /* The real upload pipeline, shared by the Teacher screen and the
   * guided demo. addStep(html) is awaited after each step so every
   * value appears on screen as it is computed. Returns the paper. */
  async function performUpload(user, receiver, plain, filename, addStep) {
    // Step 1: SHA-256 hash of the plain paper
    let t0 = performance.now();
    const digest = await AES.sha256(plain);
    const hashHex = BM.bytesToHex(digest);
    await addStep(stepRow("SHA-256 hash computed", trunc(hashHex, 24, 8),
      performance.now() - t0, hashHex));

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

    // Step 3: AES encryption with a fresh random key
    t0 = performance.now();
    const aesKey = AES.newKey();
    const iv = AES.newIv();
    const ciphertext = await AES.encrypt(plain, aesKey, iv);
    await addStep(stepRow("Paper encrypted with AES",
      "fresh random 16-byte key, AES-128-CBC", performance.now() - t0));

    // Step 4: RSA-encrypt the AES key with the controller's public key
    t0 = performance.now();
    const recvPub = STORE.strsToInts(receiver.rsa_public);
    const blockSize = receiver.is_test_controller
      ? 4 // brief: weak 48-bit n -> four 4-byte blocks
      : RSA.blockSizeFor(recvPub.n, aesKey.length);
    const encKeyBlocks = RSA.wrapKey(aesKey, recvPub, blockSize);
    await addStep(stepRow("AES key encrypted with RSA",
      "controller's public key · " + encKeyBlocks.length +
      " block(s) of " + blockSize + " byte(s)", performance.now() - t0));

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
    };
    store.papers.push(paper);
    STORE.saveStore(store);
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
      flash("No Exam Controller exists yet — register one first.");
      return;
    }
    if (!file && !sampleChosen) {
      flash("Please pick a question paper file, or use the built-in sample paper.");
      return;
    }
    const btn = $("upload-submit");
    btn.disabled = true;
    const plain = file
      ? new Uint8Array(await file.arrayBuffer())
      : new TextEncoder().encode(SAMPLE_PAPER);
    const filename = file ? file.name : SAMPLE_PAPER_NAME;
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

  /* ---------------- Screen 3: Controller ---------------- */
  async function verifyPaper(paper, controllerUser) {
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
      plain = await AES.decrypt(ciphertext, aesKey, iv);
      steps.push({ label: "Paper decrypted with AES", ok: true });
    } catch (e) {
      steps.push({
        label: "Decryption failed - the stored paper could not be opened",
        ok: false,
      });
      localStorage.setItem(VERIFY_FLAG, "1");
      return { status: "Tampered", steps: steps, plain: null };
    }
    const store = STORE.loadStore();
    const teacher = STORE.findUser(store, paper.sender);
    const digest = await AES.sha256(plain);
    const hashOk = BM.bytesToHex(digest) === paper.sha256;
    let sigOk = false;
    if (teacher && teacher.elgamal_public) {
      const elgPub = STORE.strsToInts(teacher.elgamal_public);
      const hashInt = BM.bytesToBigInt(digest);
      sigOk = ELG.verify(hashInt, BigInt(paper.signature.r),
        BigInt(paper.signature.s), elgPub);
    }
    localStorage.setItem(VERIFY_FLAG, "1");
    if (hashOk && sigOk) {
      steps.push({
        label: "Hash matches and ElGamal signature is valid", ok: true,
      });
      return { status: "Verified", steps: steps, plain: plain };
    }
    steps.push({ label: "Hash or ElGamal signature check FAILED", ok: false });
    return { status: "Tampered", steps: steps, plain: null };
  }

  async function renderController() {
    const user = currentUser();
    const store = STORE.loadStore();
    const rows = [];
    for (const paper of store.papers) {
      if (paper.receiver !== user.username) continue;
      const v = await verifyPaper(paper, user);
      rows.push({ paper: paper, status: v.status });
    }
    let html = '<div class="table-scroll"><table><tr><th>Paper</th><th>From</th>' +
      "<th>Status</th><th></th><th></th></tr>";
    if (rows.length === 0) {
      html += '<tr><td colspan="5">No papers received yet — a Teacher must ' +
        "upload one first.</td></tr>";
    }
    for (const row of rows) {
      const badge = row.status === "Verified"
        ? '<span class="badge ok">Verified</span>'
        : '<span class="badge bad">Tampered</span>';
      html += "<tr><td>" + esc(row.paper.filename) + "</td><td>" +
        esc(row.paper.sender_name) + "</td><td>" + badge + "</td>" +
        '<td><button class="btn small teal" data-open="' +
        esc(row.paper.id) + '">Open &amp; verify</button></td>' +
        '<td><button class="btn small danger" data-tamper="' +
        esc(row.paper.id) + '">Test: make tampered copy</button></td></tr>';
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
    const v = await verifyPaper(paper, user);
    const badge = v.status === "Verified"
      ? '<span class="badge ok">Verified</span>'
      : '<span class="badge bad">Tampered</span>';
    let html = '<div class="kicker">Screen 3</div>' +
      "<h1>Opening " + esc(paper.filename) + "</h1>" +
      '<p class="sub">From ' + esc(paper.sender_name) + " · " + badge + "</p>" +
      '<div class="card">';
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

  /* TEST ACTION (pure part): copy a stored paper and flip ONE byte in
   * the copy. The original is untouched. Returns the copy. */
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
    });
    store.papers.push(copy);
    STORE.saveStore(store);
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
    flash("Test action done: a copy with one flipped byte was created.");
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
      });
      panel.finish();
      return out.result;
    } catch (e) {
      if (e.userStopped || stopRequested) {
        panel.finish();
        return {
          stopped: true, divisions: lastDivisions,
          factorElapsed: pageElapsed(), nBits: nBits,
        };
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
            await nextFrame();
          },
        });
      panel.finish();
      if (res.stoppedBy === "user") {
        return {
          stopped: true, divisions: res.divisions,
          factorElapsed: res.factorElapsed, nBits: nBits,
        };
      }
      return {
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
    }
  }

  function stoppedHtml(res) {
    return '<div class="success" style="background:#FFF4E0;">' +
      '<h2 style="margin-top:0;">Attack stopped by you</h2>' +
      "<p>Stopped after " + res.factorElapsed.toFixed(1) + " s and " +
      fmtInt(res.divisions) + " divisions. No factor was found in that " +
      "time, and a stopped attack is not added to the results table.</p></div>";
  }

  /* ---------------- Screen 4: Attacker ---------------- */

  let lastAttackResult = null;
  let demoTestPaperId = null;

  function renderAttacker() {
    const store = STORE.loadStore();
    const sel = $("atk-paper");
    const prev = sel.value;
    sel.innerHTML = store.papers.map((p) =>
      '<option value="' + esc(p.id) + '">' + esc(p.filename) +
      " — sent to " + esc(p.receiver_name) + "</option>").join("");
    if (demoTestPaperId && store.papers.some((p) => p.id === demoTestPaperId)) {
      sel.value = demoTestPaperId;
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
    let html = '<div class="success" id="attack-result" style="background:' +
      (res.factored ? "#F9E7E4" : "#EAF6F1") + ';">';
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
      html += '<p><span class="badge bad">Target key BROKEN</span></p>';
    } else {
      html += '<div class="check fail"><span class="mark">&#10007;</span>' +
        "<span><b>n was NOT factored.</b> Trial division stopped after " +
        res.factorElapsed.toFixed(1) + " s (" + fmtInt(res.divisions) +
        " divisions tried, hard stop at 60 s).</span></div>";
      html += '<p class="note">Full attack estimate for this ' + res.nBits +
        "-bit modulus: " + esc(res.sqrtNEstimate) + " — not possible in " +
        "practice, so the AES key and the paper stay safe.</p>";
      html += '<p><span class="badge ok">Target key SECURE</span></p>';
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
        (a.factored ? '<span class="badge bad">Broken</span>'
                    : '<span class="badge ok">Secure</span>') +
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

  /* ---------------- Guided demo ---------------- */

  const DEMO_PW = "demo1234";
  let demoStage = null;
  let demoRunning = false;

  function demoHead(title) {
    const last = title.split("—").pop().trim().toLowerCase();
    demoStage = { register: "register", upload: "upload",
      verify: "verify", attack: "attack" }[last] || demoStage;
    activeStage = demoStage;
    refreshPipeline();
    const h = document.createElement("div");
    h.className = "demo-stage";
    h.textContent = title;
    $("demo-log").appendChild(h);
  }
  function demoLine(html, isCheck, ok) {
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
    $("demo-log").appendChild(d);
    return d;
  }

  async function demoAccount(name, role, weak) {
    const status = demoLine("Registering <b>" + esc(name) + "</b> (" +
      esc(role) + ") — generating keys…");
    const t0 = performance.now();
    const onProgress = (msg) => {
      status.innerHTML = "Registering <b>" + esc(name) + "</b> (" +
        esc(role) + ") — testing prime candidates, " +
        fmtInt(msg.candidatesRejected) + " rejected so far · " +
        ((performance.now() - t0) / 1000).toFixed(1) + " s";
    };
    const made = await createAccount(name, role, DEMO_PW, weak, onProgress);
    const k = made.keys;
    status.remove();
    demoLine("<b>" + esc(name) + "</b> — RSA key pair generated (" +
      made.user.rsa_bits + " bits, " + k.rsaTime.toFixed(2) + " s, " +
      fmtInt(k.rsaCandidatesTested) + " candidates tested)" +
      (role === "Teacher"
        ? "; ElGamal key pair generated (" + k.elgamalTime.toFixed(2) +
          " s, " + fmtInt(k.elgamalCandidatesTested) + " candidates tested)"
        : ""), true);
    return made.user;
  }

  async function runGuidedDemo() {
    if (demoRunning) return;
    demoRunning = true;
    clearFlash();
    const btn = $("demo-run");
    btn.disabled = true;
    $("demo-finish").classList.add("hidden");
    $("demo-log").innerHTML = "";
    $("demo-status").textContent = "Running — every value below is computed live.";
    try {
      // Stage 1 — Register (real key generation for all four accounts)
      demoHead("Stage 1 — Register");
      const teacher = await demoAccount("Demo Teacher", "Teacher", false);
      const controller = await demoAccount("Demo Controller", "Exam Controller", false);
      const testCtl = await demoAccount("Demo Test Controller", "Exam Controller", true);
      const attacker = await demoAccount("Demo Attacker", "Attacker", false);

      // Stage 2 — Upload the built-in sample paper to both controllers
      demoHead("Stage 2 — Upload");
      const plain = new TextEncoder().encode(SAMPLE_PAPER);
      const addStep = async (html) => { demoLine(html); await nextFrame(); };
      demoLine("Demo Teacher uploads <b>" + SAMPLE_PAPER_NAME +
        "</b> to Demo Controller:");
      const paperReal = await performUpload(teacher, controller, plain,
        SAMPLE_PAPER_NAME, addStep);
      demoLine("Only the encrypted paper is stored.", true);
      demoLine("Demo Teacher uploads the same paper to the Demo Test Controller:");
      const paperTest = await performUpload(teacher, testCtl, plain,
        SAMPLE_PAPER_NAME, addStep);
      demoLine("Only the encrypted paper is stored.", true);

      // Stage 3 — Verify: open as controller, then a tampered copy
      demoHead("Stage 3 — Verify");
      STORE.setSession(controller.username);
      let v = await verifyPaper(paperReal, controller);
      for (const s of v.steps) demoLine(esc(s.label), true, s.ok);
      demoLine("Status: <b>Verified</b> — the paper opens.", true);
      const copy = createTamperedCopy(paperReal);
      demoLine("Test action: a copy of the stored paper was made and one " +
        "byte in the copy was flipped.");
      v = await verifyPaper(copy, controller);
      for (const s of v.steps) demoLine(esc(s.label), true, s.ok);
      demoLine("Status: <b>Tampered</b> — the paper is refused and never opened.", true, false);

      // Stage 4 — Attack: hand over on the Attacker screen
      demoHead("Stage 4 — Attack");
      STORE.setSession(attacker.username);
      demoTestPaperId = paperTest.id;
      demoLine("Signed in as <b>Demo Attacker</b>. The intercepted paper " +
        "sent to the Demo Test Controller (48-bit key) is selected on the " +
        "Attacker screen.");
      $("demo-status").textContent =
        "Demo complete — continue hands-on whenever you like.";
      $("demo-finish").classList.remove("hidden");
      renderTopbar();
      refreshPipeline();
    } catch (err) {
      flash("Guided demo stopped: " + err.message);
      $("demo-status").textContent = "The demo stopped — see the message above.";
    } finally {
      btn.disabled = false;
      demoRunning = false;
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
        '<div class="step-line">Weak key ready: n is <b>' + nBits +
        ' bits</b> · n = <span class="mono">' +
        esc(trunc(kp.publicKey.n.toString(16), 40, 12)) +
        '</span></div>' +
        '<div class="step-line">A fresh AES key was wrapped as ' +
        blocks.length + " RSA block(s) of " + blockSize +
        ' byte(s), and the lab paper was encrypted (' + ct.length +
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
    let html = '<div class="success" style="background:#F9E7E4;">' +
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
        '<div class="success"><h2 style="margin-top:0;">Not factored</h2>' +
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
          '<div class="success"><h2 style="margin-top:0;">Real key SECURE</h2>' +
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

  document.addEventListener("DOMContentLoaded", () => {
    // main screens
    $("register-form").addEventListener("submit", onRegister);
    $("login-form").addEventListener("submit", onLogin);
    $("upload-form").addEventListener("submit", onUpload);
    $("goto-register").addEventListener("click", (e) => {
      e.preventDefault(); clearFlash(); showView("view-register");
    });
    $("goto-login").addEventListener("click", (e) => {
      e.preventDefault(); clearFlash(); renderLogin(); showView("view-login");
    });
    $("logout-link").addEventListener("click", () => {
      STORE.setSession(null);
      clearFlash();
      renderLogin();
      showView("view-home");
    });
    $("atk-paper").addEventListener("change", renderAttackerDetail);
    $("use-sample").addEventListener("click", () => {
      sampleChosen = true;
      $("paper").value = "";
      $("sample-chosen").textContent =
        " — " + SAMPLE_PAPER_NAME + " will be uploaded.";
    });
    $("paper").addEventListener("change", () => {
      if ($("paper").files[0]) {
        sampleChosen = false;
        $("sample-chosen").textContent = "";
      }
    });

    // nav + home
    document.querySelectorAll("[data-nav]").forEach((el) =>
      el.addEventListener("click", (e) => {
        e.preventDefault();
        clearFlash();
        const target = el.dataset.nav;
        if (target === "home") showView("view-home");
        else if (target === "demo") showView("view-demo");
        else if (target === "labs") {
          if (el.dataset.lab) gotoLab(el.dataset.lab);
          else showView("view-labs");
        } else if (target === "screens") {
          if (currentUser()) goDashboard();
          else { renderLogin(); showView("view-login"); }
        }
      }));
    $("home-demo").addEventListener("click", () => showView("view-demo"));
    $("home-register").addEventListener("click", () => showView("view-register"));
    $("home-login").addEventListener("click", () => {
      renderLogin(); showView("view-login");
    });
    $("home-dashboard").addEventListener("click", goDashboard);

    // guided demo
    $("demo-run").addEventListener("click", runGuidedDemo);
    $("demo-to-attacker").addEventListener("click", () => {
      clearFlash();
      goDashboard(); // session is the Demo Attacker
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
    hlUpdate();
    rlRenderMsgs();
    if (currentUser()) goDashboard();
    else showView("view-home");
  });
})();
