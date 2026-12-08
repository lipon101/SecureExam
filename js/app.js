/* app.js — SecureExam web edition: the four screens and their flow.
 *
 * A browser-only mirror of the Flask app.py: Register (Screen 1),
 * Teacher upload (Screen 2), Controller received/open (Screen 3) and
 * Attacker (Screen 4). The two slow jobs — RSA-2048 key generation and
 * the 60-second trial-division attack — run in a Web Worker built from
 * the same crypto module files, so the page never freezes; if a Worker
 * cannot be started (e.g. some file:// setups), the same functions run
 * on the main thread with repaint yields instead.
 */
(function () {
  "use strict";
  const BM = globalThis.SE.bigmath;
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
  }

  function flash(msg) {
    $("flash-area").innerHTML =
      '<div class="flash">' + esc(msg) + "</div>";
    window.scrollTo(0, 0);
  }
  function clearFlash() { $("flash-area").innerHTML = ""; }

  function showView(id) {
    document.querySelectorAll(".view").forEach((v) =>
      v.classList.add("hidden"));
    $(id).classList.remove("hidden");
    renderTopbar();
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
   * page itself uses. Jobs are queued: only one runs at a time. */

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
      if (msg.type === "attack_progress") {
        if (progressHandler) progressHandler(msg.divisions, msg.elapsed);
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

  /* Key generation: Worker if possible, main-thread fallback otherwise.
   * Returns the same shape either way. */
  async function generateKeys(weak, isTeacher, progressText) {
    try {
      const res = await runWorkerJob(
        { type: "keygen", weak: weak, isTeacher: isTeacher });
      return res;
    } catch (e) {
      // Fallback: run here, yielding between prime candidates so the
      // "generating keys…" spinner can paint. Throttled to at most one
      // repaint per 50 ms — yielding on every candidate would make
      // key generation tens of times slower.
      let lastYield = 0;
      const yieldHook = async () => {
        const t = performance.now();
        if (t - lastYield >= 50) {
          lastYield = t;
          await nextFrame();
        }
      };
      const t0 = performance.now();
      const rsa = weak
        ? await RSA.generateKeypair({ primeBits: 24, yieldHook })
        : await RSA.generateKeypair({ bits: 2048, yieldHook });
      const rsaTime = (performance.now() - t0) / 1000;
      let elg = null, elgamalTime = null;
      if (isTeacher) {
        const t1 = performance.now();
        elg = await ELG.generateKeypair(512, yieldHook);
        elgamalTime = (performance.now() - t1) / 1000;
      }
      return {
        rsaPublic: STORE.intsToStrs(rsa.publicKey),
        rsaPrivate: STORE.intsToStrs(rsa.privateKey),
        elgamalPublic: elg ? STORE.intsToStrs(elg.publicKey) : null,
        elgamalPrivate: elg ? STORE.intsToStrs(elg.privateKey) : null,
        rsaTime: rsaTime,
        elgamalTime: elgamalTime,
      };
    }
  }

  /* ---------------- password hashing (mirrors Python) ----------------
   * sha256(salt_bytes + password.encode()).hexdigest() */
  async function hashPassword(password, saltHex) {
    const saltBytes = BM.hexToBytes(saltHex);
    const pwBytes = new TextEncoder().encode(password);
    const both = new Uint8Array(saltBytes.length + pwBytes.length);
    both.set(saltBytes, 0);
    both.set(pwBytes, saltBytes.length);
    return BM.bytesToHex(await AES.sha256(both));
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
    $("reg-progress").classList.remove("hidden");
    $("reg-progress-text").textContent = weak
      ? "Generating keys…"
      : "Generating keys… RSA key pair with Miller–Rabin primes " +
        "(a 2048-bit key can take a few seconds).";
    try {
      const keys = await generateKeys(weak, role === "Teacher");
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
      STORE.setSession(username);

      // Confirmation panel — same wording as the Flask version.
      let html = '<h2 style="margin-top:0;">Account created for ' +
        esc(name) + " (" + esc(role) + ")</h2>";
      html += '<div class="check"><span class="mark">&#10003;</span><span>' +
        "RSA key pair generated (primes checked with Miller–Rabin) — " +
        "modulus n is " + user.rsa_bits + " bits" +
        (weak ? " (WEAK test key)" : "") +
        ", generated in " + keys.rsaTime.toFixed(2) + " s</span></div>";
      if (role === "Teacher") {
        html += '<div class="check"><span class="mark">&#10003;</span><span>' +
          "ElGamal key pair generated for signing — generated in " +
          keys.elgamalTime.toFixed(2) + " s</span></div>";
      }
      html += '<button class="btn teal" id="key-result-go">' +
        "Go to my screen</button>";
      const box = $("key-result");
      box.innerHTML = html;
      box.classList.remove("hidden");
      $("key-result-go").addEventListener("click", goDashboard);
      renderTopbar();
    } catch (err) {
      flash("Key generation failed: " + err.message);
    } finally {
      btn.disabled = false;
      $("reg-progress").classList.add("hidden");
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

  function renderTeacher() {
    const store = STORE.loadStore();
    const receivers = store.users.filter((u) => u.role === "Exam Controller");
    $("receiver").innerHTML = receivers.map((r) =>
      '<option value="' + esc(r.username) + '">' + esc(r.name) +
      (r.is_test_controller ? " (Test Controller — weak 48-bit key)" : "") +
      "</option>").join("");
  }

  function stepRow(label, value, ms) {
    return '<div class="check"><span class="mark">&#10003;</span><span>' +
      esc(label) + '<br><span class="val">' + esc(value) + " · " +
      ms.toFixed(1) + " ms</span></span></div>";
  }

  async function onUpload(ev) {
    ev.preventDefault();
    clearFlash();
    const user = currentUser();
    const store = STORE.loadStore();
    const receiver = STORE.findUser(store, $("receiver").value);
    const file = $("paper").files[0];
    if (!receiver || !file) {
      flash("Please pick a question paper file and a receiver.");
      return;
    }
    const btn = $("upload-submit");
    btn.disabled = true;
    const plain = new Uint8Array(await file.arrayBuffer());
    const resultBox = $("upload-result");
    resultBox.classList.remove("hidden");
    resultBox.innerHTML = '<h2 style="margin-top:0;">Uploaded: ' +
      esc(file.name) + " → " + esc(receiver.name) + "</h2>";
    const steps = [];
    const addStep = async (html) => {
      resultBox.insertAdjacentHTML("beforeend", html);
      await nextFrame();
    };
    try {
      // Step 1: SHA-256 hash of the plain paper
      let t0 = performance.now();
      const digest = await AES.sha256(plain);
      const hashHex = BM.bytesToHex(digest);
      steps.push(stepRow("SHA-256 hash computed", trunc(hashHex, 24, 8),
        performance.now() - t0));
      await addStep(steps[steps.length - 1]);

      // Step 2: ElGamal signature on the hash
      t0 = performance.now();
      const teacherPriv = STORE.loadPrivate(user.username);
      const elgPriv = STORE.strsToInts(teacherPriv.elgamal_private);
      const hashInt = BM.bytesToBigInt(digest);
      const sig = ELG.sign(hashInt, elgPriv);
      const r = sig[0], s = sig[1];
      steps.push(stepRow("Hash signed with ElGamal",
        "(r, s) = (" + trunc(r, 14, 6) + ", " + trunc(s, 14, 6) + ")",
        performance.now() - t0));
      await addStep(steps[steps.length - 1]);

      // Step 3: AES encryption with a fresh random key
      t0 = performance.now();
      const aesKey = AES.newKey();
      const iv = AES.newIv();
      const ciphertext = await AES.encrypt(plain, aesKey, iv);
      steps.push(stepRow("Paper encrypted with AES",
        "fresh random 16-byte key, AES-128-CBC", performance.now() - t0));
      await addStep(steps[steps.length - 1]);

      // Step 4: RSA-encrypt the AES key with the controller's public key
      t0 = performance.now();
      const recvPub = STORE.strsToInts(receiver.rsa_public);
      const blockSize = receiver.is_test_controller
        ? 4 // brief: weak 48-bit n -> four 4-byte blocks
        : RSA.blockSizeFor(recvPub.n, aesKey.length);
      const encKeyBlocks = RSA.wrapKey(aesKey, recvPub, blockSize);
      steps.push(stepRow("AES key encrypted with RSA",
        "controller's public key · " + encKeyBlocks.length +
        " block(s) of " + blockSize + " byte(s)", performance.now() - t0));
      await addStep(steps[steps.length - 1]);

      // Store ONLY the encrypted paper (as hex, in the public store)
      const paperId = BM.bytesToHex(BM.randomBytes(6));
      store.papers.push({
        id: paperId,
        filename: file.name,
        sender: user.username, sender_name: user.name,
        receiver: receiver.username, receiver_name: receiver.name,
        enc_paper_hex: BM.bytesToHex(ciphertext),
        iv_hex: BM.bytesToHex(iv),
        enc_key_blocks: encKeyBlocks.map((b) => String(b)),
        block_size: blockSize,
        sha256: hashHex,
        signature: { r: String(r), s: String(s) },
        tampered_copy: false,
      });
      STORE.saveStore(store);
      resultBox.insertAdjacentHTML("beforeend",
        '<p style="margin:10px 0 0;"><b>Uploaded. Only the encrypted ' +
        "paper is stored.</b></p>");
    } catch (err) {
      flash("Upload failed: " + err.message);
    } finally {
      btn.disabled = false;
    }
  }

  /* ---------------- Screen 3: Controller ----------------
   * Decrypt and verify one paper for its controller (mirror of the
   * Python verify_paper). RSA decryption uses CRT. A paper is only
   * 'Verified' if BOTH the SHA-256 hash and the ElGamal signature check
   * out; otherwise it is 'Tampered' and is not opened. */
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
    let html = "<table><tr><th>Paper</th><th>From</th><th>Status</th>" +
      "<th></th><th></th></tr>";
    if (rows.length === 0) {
      html += '<tr><td colspan="5">No papers received yet.</td></tr>';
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
    html += "</table>";
    $("controller-rows").innerHTML = html;
    document.querySelectorAll("[data-open]").forEach((b) =>
      b.addEventListener("click", () => openPaperView(b.dataset.open)));
    document.querySelectorAll("[data-tamper]").forEach((b) =>
      b.addEventListener("click", () => makeTamperedCopy(b.dataset.tamper)));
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
        '<pre class="paper" id="paper-content">' + esc(content) + "</pre>";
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

  /* TEST ACTION: copy a stored paper and flip ONE byte in the copy, so a
   * genuine Tampered case can be demonstrated. The original is untouched. */
  function makeTamperedCopy(paperId) {
    clearFlash();
    const user = currentUser();
    const store = STORE.loadStore();
    const paper = store.papers.find((p) => p.id === paperId);
    if (!paper || paper.receiver !== user.username) {
      flash("Paper not found.");
      return;
    }
    const data = BM.hexToBytes(paper.enc_paper_hex);
    const mid = Math.floor(data.length / 2);
    data[mid] ^= 0xFF; // flip one byte in the COPY
    const copy = Object.assign({}, paper, {
      id: BM.bytesToHex(BM.randomBytes(6)),
      enc_paper_hex: BM.bytesToHex(data),
      filename: paper.filename + " (tampered copy)",
      tampered_copy: true,
    });
    store.papers.push(copy);
    STORE.saveStore(store);
    flash("Test action done: a copy with one flipped byte was created.");
    renderController();
  }

  /* ---------------- Screen 4: Attacker ---------------- */

  let lastAttackResult = null; // mirrors the Flask session's attack_result

  function renderAttacker() {
    const store = STORE.loadStore();
    const sel = $("atk-paper");
    const prev = sel.value;
    sel.innerHTML = store.papers.map((p) =>
      '<option value="' + esc(p.id) + '">' + esc(p.filename) +
      " — sent to " + esc(p.receiver_name) + "</option>").join("");
    if (prev && store.papers.some((p) => p.id === prev)) sel.value = prev;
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
    let html = "<h2>Intercepted: " + esc(paper.filename) + "</h2><table>";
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
    html += "</table>";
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
      html += "<table>" +
        '<tr><th style="width:120px;">p</th><td class="mono">' +
        esc(res.p) + "</td></tr>" +
        '<tr><th>q</th><td class="mono">' + esc(res.q) + "</td></tr>" +
        '<tr><th>&phi;(n)</th><td class="mono">' + esc(res.phi) + "</td></tr>" +
        '<tr><th>d</th><td class="mono">' + esc(res.d) + "</td></tr>" +
        '<tr><th>Recovered AES key</th><td class="mono">' +
        esc(res.aesKeyHex) + "</td></tr></table>";
      html += "<h2>Recovered paper</h2>" +
        '<pre class="paper" id="recovered-paper">' +
        esc(res.recoveredPaper) + "</pre>";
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
    let html = "<h2>Attack results so far</h2><table>" +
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
    html += "</table>";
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
    const prog = $("atk-progress");
    prog.classList.remove("hidden");
    const progText = $("atk-progress-text");
    progText.textContent = "Trying to break… starting trial division.";
    const onProgress = (divisions, elapsed) => {
      progText.textContent = "Trying to break… " + fmtInt(divisions) +
        " divisions tried (" + elapsed.toFixed(1) + " s of 60 s).";
    };
    let res;
    try {
      const out = await runWorkerJob({
        type: "attack",
        n: receiver.rsa_public.n,
        e: receiver.rsa_public.e,
        blocks: paper.enc_key_blocks,
        blockSize: paper.block_size,
        encPaperHex: paper.enc_paper_hex,
        ivHex: paper.iv_hex,
      }, onProgress);
      res = out.result;
    } catch (e) {
      // Fallback: same attack on the main thread, yielding at each
      // progress point so the progress text can repaint.
      res = await ATK.attackPaper(
        BigInt(receiver.rsa_public.n), BigInt(receiver.rsa_public.e),
        paper.enc_key_blocks.map((b) => BigInt(b)), paper.block_size,
        BM.hexToBytes(paper.enc_paper_hex), BM.hexToBytes(paper.iv_hex),
        {
          timeLimit: 60.0,
          yieldHook: async (divisions, elapsed) => {
            onProgress(divisions, elapsed);
            await nextFrame();
          },
        });
      res = {
        nBits: res.nBits, e: String(res.e), factored: res.factored,
        divisions: res.divisions, factorElapsed: res.factorElapsed,
        stoppedBy: res.stoppedBy, sqrtNEstimate: res.sqrtNEstimate,
        p: res.p !== undefined ? String(res.p) : null,
        q: res.q !== undefined ? String(res.q) : null,
        phi: res.phi !== undefined ? String(res.phi) : null,
        d: res.d !== undefined ? String(res.d) : null,
        aesKeyHex: res.aesKeyHex || null,
        recoveredPaper: res.recoveredPaper || null,
      };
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
    prog.classList.add("hidden");
    btn.disabled = false;
    renderAttackResult(res);
    renderAttackHistory();
  }

  /* ---------------- wiring ---------------- */

  document.addEventListener("DOMContentLoaded", () => {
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
      showView("view-login");
    });
    $("atk-paper").addEventListener("change", renderAttackerDetail);
    renderLogin();
    if (currentUser()) goDashboard();
    else showView("view-login");
  });
})();
