<div align="center">

# SecureExam

**Send an exam paper nobody can read or change.**

A teacher sends the final exam to the exam controller. Four pieces of real
cryptography keep it secret, prove it was not touched, and prove who sent it.
Then an attacker tries to break in.

[![Live](https://img.shields.io/badge/Live-lipon101.github.io%2FSecureExam-0e7a5f?style=for-the-badge)](https://lipon101.github.io/SecureExam/)
[![Course](https://img.shields.io/badge/CSE%20446-Cryptography%20Lab-1f3864?style=for-the-badge)](https://github.com/lipon101/SecureExam)
[![Stack](https://img.shields.io/badge/Vanilla%20JS%20%2B%20BigInt-No%20dependencies-c9a227?style=for-the-badge)](index.html)

</div>

![SecureExam home screen](web-screenshots/00_start.png)

## Try it

**▶ https://lipon101.github.io/SecureExam/** — runs entirely in your browser.
No server, no sign-up, nothing to install.

Press **Start step by step**: 12 short steps, one click at a time — the teacher
gets her keys, sends the paper, the controller opens and verifies it, and the
attacker breaks the weak key but not the real one. Every step explains in plain
words what just happened. Accounts, keys and papers never leave your browser.

## The four tools

| Tool | Algorithm | Job |
|---|---|---|
| **Fingerprint** | SHA-256 | A short code made from the whole paper. Change one letter and the code changes completely. |
| **Stamp** | ElGamal signature | Only the teacher can make it, anyone can check it. Proves who sent the paper. |
| **Lock** | AES-128-CBC | Turns the paper into unreadable bytes with a fresh secret key for every paper. |
| **Envelope** | RSA-2048 | Locks that secret key with the controller's public key, so only the controller can open it. |

**Send:** fingerprint → stamp → lock the paper → seal the key. Only the locked
paper is stored.
**Open:** unseal the key (RSA with CRT) → unlock the paper → check the
fingerprint and the stamp → **Verified**, or **Tampered** and refused.

## Written from scratch

Per the project brief, only AES and SHA-256 use a library (WebCrypto).
Everything else is hand-written:

- **Miller–Rabin** prime generation, 40 rounds — `js/miller_rabin.js`
- **RSA** key generation, key wrapping, **CRT** decryption — `js/rsa_core.js`
- **ElGamal** signature over the SHA-256 hash — `js/elgamal.js`
- **Trial-division factoring** attack — `js/attacker.js`

Parameters: RSA-2048 (two 1024-bit primes, top two bits set so the modulus is
exactly 2048 bits, e = 65537) · ElGamal 512-bit prime · weak training key from
two 24-bit primes (≈ 48-bit modulus).

## Security evaluation

The attacker sees only the locked paper, the sealed key and the public key (n, e).
His only way in is factoring n:

- **Weak key (≈ 48-bit): broken** in well under a second — p, q, d and the AES
  key recovered, paper read.
- **Real key (2048-bit): secure** — not factored inside the 60-second limit;
  the full attack needs ≈ 2¹⁰²⁴ divisions.
- **One byte changed:** fingerprint mismatch → **Tampered** → never opened.

## Layout

```
index.html    Interface — Home, Step by step, Accounts, Send a paper,
              Received papers, Attacker, Try it yourself, How it works
css/          All styling, no framework
js/           Crypto modules above, plus store.js (public/private split),
              worker.js (keygen + attack in a Web Worker),
              inspector.js (live log), app.js (screens and the 12 steps)
web-screenshots/   Screenshots of this code
report/            Project report (SecureExam_Report.pdf)
```

## Run locally

```bash
python3 -m http.server 8000   # then visit http://localhost:8000
```

No build step, no dependencies.

## Limitations

Data lives only in each visitor's browser (localStorage, ≈ 5 MB), so it suits
text-sized papers and two people cannot exchange papers through the hosted
page. AES-CBC is used; an authenticated mode such as GCM is the production
upgrade.

## Author

**Md. Torikul Islam Lipon** — ID 22235103255 · Intake 51 · Section 12
Department of CSE, Bangladesh University of Business and Technology (BUBT)
CSE 446 — Introduction to Cryptography Lab · Individual project
