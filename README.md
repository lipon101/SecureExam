# SecureExam — Secure Exam Question Paper Transmission System

A CSE 446 (Introduction to Cryptography Lab) individual project by
**Md. Torikul Islam Lipon** (ID 22235103255, Intake 51, Section 12, BUBT).

SecureExam sends an exam question paper from a teacher to the exam controller
so that no one else can read it, any change to it is detected, and the sender
can be proved. An Attacker role then tries to break the system from the
intercepted values alone.

## Live demo

The live web edition runs entirely in the visitor's browser (no server):
**GitHub Pages link will appear here once Pages is enabled**
(Repository → Settings → Pages → Deploy from branch `main`, folder `/ (root)`).

Each visitor's demo data is stored only in their own browser (localStorage).

## How it works

| Purpose | Technique |
|---|---|
| Keep the paper secret | AES-128-CBC, fresh random key + IV per paper |
| Share the AES key | RSA (hand-written), e = 65537 |
| Generate RSA primes | Miller–Rabin test, hand-written (40 rounds) |
| Faster decryption | RSA with CRT (dp, dq, qInv) |
| Prove the sender | ElGamal digital signature (512-bit prime, signs the hash) |
| Detect changes | SHA-256 |

Security evaluation: a weak test key built from two 24-bit primes (~48-bit n)
is broken end-to-end by trial-division factoring; the real 2048-bit key is not
factored within the 60-second attack limit (~2^1024 divisions would be needed).

## Repository layout

- `index.html`, `css/`, `js/` — the browser edition (static site, no build
  step, no external dependencies). Crypto modules in `js/` mirror the Python
  modules one-to-one.
- `python-app/` — the original Python/Flask edition: hand-written
  `crypto_core/` (Miller–Rabin, RSA + CRT, ElGamal, attacker), Flask screens,
  tests. Run it with:

  ```bash
  cd python-app
  python3 -m venv venv
  ./venv/bin/pip install -r requirements.txt
  ./venv/bin/python app.py   # http://127.0.0.1:5000
  ```

- `web-screenshots/` — genuine screenshots of the browser edition running the
  full demo flow (register, upload, Verified/Tampered, attacker break).

Only AES (PyCryptodome / WebCrypto) and SHA-256 (hashlib / WebCrypto) come
from libraries, as the project brief allows; RSA, Miller–Rabin, CRT and the
ElGamal signature are written from scratch in both editions.
