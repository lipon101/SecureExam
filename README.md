<div align="center">

# SecureExam

**A secure exam question paper transmission system — built from scratch with hybrid cryptography.**

The teacher sends a question paper to the exam controller so that **no one else can read it**,
**any change is detected**, and **the sender can be proved** — then an Attacker tries to break it.

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Try%20it%20in%20your%20browser-0e7a5f?style=for-the-badge)](https://lipon101.github.io/SecureExam/)
[![Course](https://img.shields.io/badge/Course-CSE%20446%20Cryptography%20Lab-1f3864?style=for-the-badge)](https://github.com/lipon101/SecureExam)
[![Python](https://img.shields.io/badge/Python%20edition-Flask-2f6fa7?style=for-the-badge)](python-app/)
[![JavaScript](https://img.shields.io/badge/Web%20edition-Vanilla%20JS%20%2B%20BigInt-c9a227?style=for-the-badge)](index.html)

</div>

---

## Try it live

### ▶ https://lipon101.github.io/SecureExam/

The live edition runs **entirely in your browser** — no server, no sign-up, nothing to install.
Press **Start — step by step** and do the whole journey one click at a time: the teacher gets
her keys, sends the paper, the controller opens and verifies it, and the Attacker tries to break
the small key and then the real key. Each step explains in plain words what just happened.
Your accounts, keys and papers never leave your own browser.

![SecureExam start screen — one button begins the step-by-step journey](web-screenshots/00_start.png)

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
(AES, fresh key) → encrypt the AES key (RSA, controller's public key) → the server stores
**only the encrypted file**.

**Controller side** — decrypt the AES key (RSA with **CRT**) → decrypt the paper (AES) →
recompute the hash → verify the signature → **Verified** (paper opens) or **Tampered**
(paper is refused).

| Component | Implementation |
|---|---|
| AES-128-CBC, fresh 16-byte key + IV per paper | Library (PyCryptodome / WebCrypto) — allowed by the brief |
| SHA-256 | Library (hashlib / WebCrypto) — allowed by the brief |
| RSA key generation, encryption, **CRT decryption** | **Written from scratch** |
| Prime generation — Miller–Rabin test (40 rounds) | **Written from scratch** |
| ElGamal digital signature (signs the SHA-256 hash) | **Written from scratch** |
| Trial-division factoring attack | **Written from scratch** |

Key parameters: RSA-2048 (two 1024-bit primes, e = 65537) · ElGamal 512-bit prime ·
weak test key from two 24-bit primes (≈ 48-bit modulus, AES key wrapped as 4 × 4-byte blocks).

---

## Security evaluation — measured results

The Attacker sees only the encrypted paper, the encrypted AES key and the public key (n, e).
His only way in is to factor n. Real results from an actual run of the Python edition
(full data in the project report; the browser edition reproduces the same attack):

| Target | Modulus | Outcome |
|---|---|---|
| Test Controller (weak key) | 48-bit, n = 140,748,974,765,429 | **Broken** — factored in **0.69 s** (5,566,470 divisions): p = 11,132,941, q = 12,642,569, d recovered, AES key recovered, paper decrypted byte-for-byte |
| Exam Controller (real key) | 2048-bit | **Secure** — not factored in the 60.0 s limit (~91 million divisions tried); a full attack needs ≈ 2¹⁰²⁴ divisions |

A tampered copy of a paper (one byte flipped) is listed as **Tampered** and is never opened.

---

## Repository layout

```
SecureExam/
├── index.html, css/, js/   # Live web edition — static, no build step, no dependencies
│                           # js/ modules mirror the Python crypto modules one-to-one
├── python-app/             # Python / Flask edition (the submitted system)
│   ├── app.py              # Flask app — register, upload, controller, attacker
│   ├── crypto_core/        # miller_rabin.py · rsa_core.py · elgamal.py
│   │                       # aes_wrap.py · attacker.py  (all hand-written except AES/SHA-256)
│   ├── templates/          # The four screens
│   └── tests/              # Crypto unit tests + full end-to-end test
├── web-screenshots/        # Genuine screenshots of the live edition's step-by-step journey
└── README.md
```

## Run it locally

**Web edition** — open `index.html` in a browser, or serve the folder:

```bash
python3 -m http.server 8000   # then visit http://localhost:8000
```

**Python edition**

```bash
cd python-app
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
./venv/bin/python app.py      # http://127.0.0.1:5000
./venv/bin/python -m tests.test_crypto   # crypto self-checks
./venv/bin/python -m tests.e2e_test      # full end-to-end run (≈ 2 min, includes the 60 s attack)
```

## Honest limitations

- Both editions are single-machine demonstrations: public keys live in the public store and
  private keys in a separate store on the same machine, modelling the real rule that private
  keys stay with their owners.
- In the web edition each visitor's data is stored only in their own browser
  (localStorage, ≈ 5 MB), so it suits text-sized demo papers, and two people cannot exchange
  papers through the hosted page.
- AES is used in CBC mode; an authenticated mode such as GCM is the natural production upgrade.

## Author

**Md. Torikul Islam Lipon** — ID 22235103255 · Intake 51 · Section 12
Department of CSE, Bangladesh University of Business and Technology (BUBT)
Course: CSE 446 — Introduction to Cryptography Lab · Individual project
