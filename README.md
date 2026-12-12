<div align="center">

# SecureExam

**A secure exam question paper transmission system — built from scratch with hybrid cryptography.**

The teacher sends a question paper to the exam controller so that **no one else can read it**,
**any change is detected**, and **the sender can be proved** — then an Attacker tries to break it.

[![Live](https://img.shields.io/badge/Live-Try%20it%20in%20your%20browser-0e7a5f?style=for-the-badge)](https://lipon101.github.io/SecureExam/)
[![Course](https://img.shields.io/badge/Course-CSE%20446%20Cryptography%20Lab-1f3864?style=for-the-badge)](https://github.com/lipon101/SecureExam)
[![JavaScript](https://img.shields.io/badge/Vanilla%20JS%20%2B%20BigInt-No%20dependencies-c9a227?style=for-the-badge)](index.html)

</div>

---

## Try it live

### ▶ https://lipon101.github.io/SecureExam/

SecureExam runs **entirely in your browser** — no server, no sign-up, nothing to install.
Press **Start step by step** and do the whole journey one click at a time: the teacher gets
her keys, sends the paper, the controller opens and verifies it, and the Attacker tries to
break the weak key and then the real key. Each step explains in plain words what just happened.
Your accounts, keys and papers never leave your own browser.

![Home screen — "Send an exam paper nobody can read or change", with the Teacher, Controller and Attacker diagram](web-screenshots/00_start.png)

---

## Screenshots

Every screenshot below is from this exact code, taken during one real run of the
12 steps. The values change on every run because the keys are made from fresh
random prime numbers.

**Step 1 — Give the teacher a key pair** (Miller–Rabin prime search + RSA-2048 + ElGamal)

![Step 1 — the teacher's keys are generated](web-screenshots/01_step1_teacher_keys.png)

**Step 5 — Take the paper's fingerprint** (SHA-256)

![Step 5 — the SHA-256 fingerprint of the paper](web-screenshots/02_step5_fingerprint.png)

**Step 8 — Seal the key and send it** (RSA key wrapping)

![Step 8 — the AES key is sealed with the controller's public key and the paper is sent](web-screenshots/03_step8_send.png)

**Step 9 — The controller opens it** (RSA with CRT + fingerprint and signature checks → Verified)

![Step 9 — the controller opens the paper and every check passes: Verified](web-screenshots/04_step9_verified.png)

**Step 11 — The attacker breaks the weak key** (trial-division factoring of the 48-bit training key)

![Step 11 — the attacker factors the weak key and recovers the paper](web-screenshots/05_step11_broken.png)

**Step 12 — The attacker tries the real key** (same attack against RSA-2048, live division counter)

![Step 12 — attacking the real 2048-bit key with the live counter running](web-screenshots/06_step12_real_key.png)

---

## Why this project exists

Question papers are often shared by email or pen drive. Anyone who gets the file can read or
leak it, and nobody can tell whether it was changed. SecureExam replaces trust with
cryptography and gives three guarantees:

| Guarantee | Meaning | Provided by |
|---|---|---|
| **Confidentiality** | Only the intended controller can read the paper | AES + RSA |
| **Integrity** | A change of even one byte is detected before opening | SHA-256 + signature |
| **Authenticity** | The controller can prove which teacher sent the paper | ElGamal signature |

---

## How it works

**Teacher side** — hash the paper (SHA-256) → sign the hash (ElGamal) → encrypt the paper
(AES, fresh key) → encrypt the AES key (RSA, controller's public key) → only the
**encrypted paper** is stored.

**Controller side** — decrypt the AES key (RSA with **CRT**) → decrypt the paper (AES) →
recompute the hash → verify the signature → **Verified** (paper opens) or **Tampered**
(paper is refused).

| Component | Implementation |
|---|---|
| AES-128-CBC, fresh 16-byte key + IV per paper | WebCrypto — library use allowed by the brief |
| SHA-256 | WebCrypto — library use allowed by the brief |
| RSA key generation, encryption, **CRT decryption** | **Written from scratch** (`js/rsa_core.js`) |
| Prime generation — Miller–Rabin test (40 rounds) | **Written from scratch** (`js/miller_rabin.js`) |
| ElGamal digital signature (signs the SHA-256 hash) | **Written from scratch** (`js/elgamal.js`) |
| Trial-division factoring attack | **Written from scratch** (`js/attacker.js`) |

Key parameters: RSA-2048 (two 1024-bit primes with the top two bits set, so the modulus is
exactly 2048 bits; e = 65537) · ElGamal 512-bit prime · weak training key from two 24-bit
primes (≈ 48-bit modulus, AES key wrapped as 4 × 4-byte blocks).

---

## Security evaluation

The Attacker sees only the encrypted paper, the encrypted AES key and the public key (n, e).
His only way in is to factor n by trial division:

| Target | Modulus | Outcome |
|---|---|---|
| Training controller (weak key) | ≈ 48-bit | **Broken** — factored in well under a second; p, q and d recovered, AES key recovered, paper read |
| Exam controller (real key) | 2048-bit | **Secure** — not factored inside the 60-second limit; a full attack needs ≈ 2¹⁰²⁴ divisions |

A copy of a paper with one byte changed fails the fingerprint check, is marked
**Tampered**, and is never opened (Step 10).

---

## Repository layout

```
SecureExam/
├── index.html          # The whole interface — Home, Step by step, Accounts,
│                       # Send a paper, Received papers, Attacker, Try it yourself,
│                       # How it works
├── css/
│   └── style.css       # All styling, no framework
├── js/
│   ├── bigmath.js      # BigInt helpers (modular inverse, modular exponent)
│   ├── miller_rabin.js # Prime generation — Miller–Rabin, 40 rounds
│   ├── rsa_core.js     # RSA key generation, wrapping, CRT decryption
│   ├── elgamal.js      # ElGamal signature — sign and verify
│   ├── aes_wrap.js     # AES-128-CBC via WebCrypto
│   ├── attacker.js     # Trial-division factoring attack
│   ├── store.js        # Public store / private store split (localStorage)
│   ├── worker.js       # Key generation and attack run in a Web Worker
│   ├── inspector.js    # The live log — every operation, with its real values
│   └── app.js          # Screens, the 12 steps, and all interaction
├── web-screenshots/    # Screenshots of this code, one real run (see above)
└── README.md
```

## Run it locally

Open `index.html` in a browser, or serve the folder:

```bash
python3 -m http.server 8000   # then visit http://localhost:8000
```

No build step and no dependencies — plain HTML, CSS and JavaScript.

## Honest limitations

- Each visitor's accounts, keys and papers are stored only in their own browser
  (localStorage, ≈ 5 MB), so it suits text-sized papers, and two people cannot
  exchange papers through the hosted page. The public/private store split models
  the real rule that private keys stay with their owners.
- AES is used in CBC mode; an authenticated mode such as GCM is the natural
  production upgrade.

## Author

**Md. Torikul Islam Lipon** — ID 22235103255 · Intake 51 · Section 12
Department of CSE, Bangladesh University of Business and Technology (BUBT)
Course: CSE 446 — Introduction to Cryptography Lab · Individual project
