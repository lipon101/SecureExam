"""SecureExam - Flask web app.

A teacher sends an exam question paper to the Exam Controller so that no one
else can read or change it, and the sender is provable. RSA (with Miller-Rabin
prime generation and CRT decryption) and the ElGamal signature are
hand-written in crypto_core/; AES comes from pycryptodome and SHA-256 from
hashlib, as the project brief allows.
"""
import hashlib
import json
import os
import re
import secrets
import time
from functools import wraps

from flask import (Flask, flash, redirect, render_template, request, session,
                   url_for)

from crypto_core import aes_wrap, attacker, elgamal, rsa_core

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
STORE_PATH = os.path.join(DATA, "store.json")
PRIVATE_DIR = os.path.join(DATA, "private")
PAPERS_DIR = os.path.join(DATA, "papers")

for _d in (DATA, PRIVATE_DIR, PAPERS_DIR):
    os.makedirs(_d, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "secureexam-demo-secret-key")
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024


# --------------------------------------------------------------------------
# Storage helpers (public data in store.json; private keys kept separately)
# --------------------------------------------------------------------------

def load_store():
    if not os.path.exists(STORE_PATH):
        return {"users": [], "papers": [], "attacks": []}
    with open(STORE_PATH, encoding="utf-8") as f:
        return json.load(f)


def save_store(store):
    with open(STORE_PATH, "w", encoding="utf-8") as f:
        json.dump(store, f, indent=2)


def save_private(username, private_data):
    path = os.path.join(PRIVATE_DIR, f"{username}_private.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(private_data, f, indent=2)


def load_private(username):
    path = os.path.join(PRIVATE_DIR, f"{username}_private.json")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def ints_to_strs(d):
    return {k: str(v) for k, v in d.items()}


def strs_to_ints(d):
    return {k: int(v) for k, v in d.items()}


def find_user(store, username):
    return next((u for u in store["users"] if u["username"] == username), None)


def slugify(name, store):
    base = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_") or "user"
    slug, i = base, 2
    while find_user(store, slug):
        slug = f"{base}_{i}"
        i += 1
    return slug


def hash_password(password, salt_hex):
    return hashlib.sha256(bytes.fromhex(salt_hex) + password.encode()).hexdigest()


def trunc(value, head=16, tail=8):
    s = str(value)
    if len(s) <= head + tail + 1:
        return s
    return f"{s[:head]}…{s[-tail:]}"


app.jinja_env.filters["trunc"] = trunc


# --------------------------------------------------------------------------
# Auth helpers
# --------------------------------------------------------------------------

def current_user():
    username = session.get("username")
    if not username:
        return None
    return find_user(load_store(), username)


def login_required(role=None):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = current_user()
            if user is None:
                return redirect(url_for("login"))
            if role and user["role"] != role:
                flash("That screen is for a different role.")
                return redirect(url_for("dashboard"))
            return fn(user, *args, **kwargs)
        return wrapper
    return deco


# --------------------------------------------------------------------------
# Routes: home, register, login
# --------------------------------------------------------------------------

@app.route("/")
def index():
    return redirect(url_for("dashboard") if current_user() else url_for("login"))


@app.route("/dashboard")
def dashboard():
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    if user["role"] == "Teacher":
        return redirect(url_for("teacher"))
    if user["role"] == "Exam Controller":
        return redirect(url_for("controller"))
    return redirect(url_for("attacker_view"))


@app.route("/register", methods=["GET", "POST"])
def register():
    result = None
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        role = request.form.get("role", "Teacher")
        password = request.form.get("password", "")
        weak = request.form.get("weak_key") == "yes"  # Test Controller option
        if not name or not password:
            flash("Please enter a full name and a password.")
            return render_template("register.html", result=None)
        store = load_store()
        username = slugify(name, store)

        timings = {}
        t0 = time.perf_counter()
        if weak:
            rsa_pub, rsa_priv = rsa_core.generate_keypair(prime_bits=24)
        else:
            rsa_pub, rsa_priv = rsa_core.generate_keypair(bits=2048)
        timings["rsa"] = time.perf_counter() - t0

        elg_pub = elg_priv = None
        if role == "Teacher":
            t0 = time.perf_counter()
            elg_pub, elg_priv = elgamal.generate_keypair(bits=512)
            timings["elgamal"] = time.perf_counter() - t0

        salt = secrets.token_hex(16)
        user = {
            "username": username,
            "name": name,
            "role": role,
            "is_test_controller": bool(weak and role == "Exam Controller"),
            "salt": salt,
            "pw_hash": hash_password(password, salt),
            "rsa_public": ints_to_strs(rsa_pub),
            "rsa_bits": rsa_pub["n"].bit_length(),
            "elgamal_public": ints_to_strs(elg_pub) if elg_pub else None,
        }
        store["users"].append(user)
        save_store(store)
        save_private(username, {
            "rsa_private": ints_to_strs(rsa_priv),
            "elgamal_private": ints_to_strs(elg_priv) if elg_priv else None,
        })
        result = {
            "name": name, "role": role, "username": username,
            "rsa_bits": user["rsa_bits"], "weak": weak,
            "is_teacher": role == "Teacher",
            "rsa_time": timings["rsa"],
            "elgamal_time": timings.get("elgamal"),
        }
        session["username"] = username
    return render_template("register.html", result=result)


@app.route("/login", methods=["GET", "POST"])
def login():
    store = load_store()
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        user = find_user(store, username)
        if user and user["pw_hash"] == hash_password(password, user["salt"]):
            session["username"] = username
            return redirect(url_for("dashboard"))
        flash("Wrong username or password.")
    return render_template("login.html", users=store["users"])


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------------------------------
# Screen 2: Teacher upload
# --------------------------------------------------------------------------

@app.route("/teacher")
@login_required("Teacher")
def teacher(user):
    store = load_store()
    receivers = [u for u in store["users"] if u["role"] == "Exam Controller"]
    return render_template("teacher.html", user=user, receivers=receivers,
                           last=session.pop("last_upload", None))


@app.route("/teacher/upload", methods=["POST"])
@login_required("Teacher")
def teacher_upload(user):
    store = load_store()
    receiver = find_user(store, request.form.get("receiver", ""))
    file = request.files.get("paper")
    if receiver is None or file is None or file.filename == "":
        flash("Please pick a question paper file and a receiver.")
        return redirect(url_for("teacher"))
    plain = file.read()
    steps = []

    # Step 1: SHA-256 hash of the plain paper
    t0 = time.perf_counter()
    digest = hashlib.sha256(plain).digest()
    hash_hex = digest.hex()
    steps.append({"label": "SHA-256 hash computed",
                  "value": trunc(hash_hex, 24, 8),
                  "ms": (time.perf_counter() - t0) * 1000})

    # Step 2: ElGamal signature on the hash
    t0 = time.perf_counter()
    teacher_priv = load_private(user["username"])
    elg_priv = strs_to_ints(teacher_priv["elgamal_private"])
    hash_int = int.from_bytes(digest, "big")
    r, s = elgamal.sign(hash_int, elg_priv)
    steps.append({"label": "Hash signed with ElGamal",
                  "value": f"(r, s) = ({trunc(r, 14, 6)}, {trunc(s, 14, 6)})",
                  "ms": (time.perf_counter() - t0) * 1000})

    # Step 3: AES encryption with a fresh random key
    t0 = time.perf_counter()
    aes_key = aes_wrap.new_key()
    iv = aes_wrap.new_iv()
    ciphertext = aes_wrap.encrypt(plain, aes_key, iv)
    steps.append({"label": "Paper encrypted with AES",
                  "value": "fresh random 16-byte key, AES-128-CBC",
                  "ms": (time.perf_counter() - t0) * 1000})

    # Step 4: RSA-encrypt the AES key with the controller's public key
    t0 = time.perf_counter()
    recv_pub = strs_to_ints(receiver["rsa_public"])
    if receiver.get("is_test_controller"):
        block_size = 4  # brief: weak 48-bit n -> four 4-byte blocks
    else:
        block_size = rsa_core.block_size_for(recv_pub["n"], len(aes_key))
    enc_key_blocks = rsa_core.wrap_key(aes_key, recv_pub, block_size=block_size)
    steps.append({"label": "AES key encrypted with RSA",
                  "value": f"controller's public key · {len(enc_key_blocks)} block(s) of {block_size} byte(s)",
                  "ms": (time.perf_counter() - t0) * 1000})

    # Store ONLY the encrypted paper
    paper_id = secrets.token_hex(6)
    enc_name = f"{paper_id}.enc"
    with open(os.path.join(PAPERS_DIR, enc_name), "wb") as f:
        f.write(ciphertext)
    store["papers"].append({
        "id": paper_id,
        "filename": file.filename,
        "sender": user["username"], "sender_name": user["name"],
        "receiver": receiver["username"], "receiver_name": receiver["name"],
        "enc_file": enc_name,
        "iv_hex": iv.hex(),
        "enc_key_blocks": [str(b) for b in enc_key_blocks],
        "block_size": block_size,
        "sha256": hash_hex,
        "signature": {"r": str(r), "s": str(s)},
        "tampered_copy": False,
    })
    save_store(store)
    session["last_upload"] = {"filename": file.filename,
                              "receiver_name": receiver["name"],
                              "steps": steps}
    return redirect(url_for("teacher"))


# --------------------------------------------------------------------------
# Screen 3: Controller received papers, open + verify
# --------------------------------------------------------------------------

def verify_paper(paper, controller_user):
    """Decrypt and verify one paper for its controller.

    Returns (status, steps, plaintext_or_None). RSA decryption uses CRT.
    A paper is only 'Verified' if BOTH the SHA-256 hash and the ElGamal
    signature check out; otherwise it is 'Tampered' and is not opened.
    """
    steps = []
    priv = load_private(controller_user["username"])
    rsa_priv = strs_to_ints(priv["rsa_private"])
    enc_path = os.path.join(PAPERS_DIR, paper["enc_file"])
    with open(enc_path, "rb") as f:
        ciphertext = f.read()
    iv = bytes.fromhex(paper["iv_hex"])
    blocks = [int(b) for b in paper["enc_key_blocks"]]
    try:
        aes_key = rsa_core.unwrap_key(blocks, rsa_priv,
                                      block_size=paper["block_size"],
                                      use_crt=True)
        steps.append({"label": "AES key decrypted with RSA (using CRT)",
                      "ok": True})
        plain = aes_wrap.decrypt(ciphertext, aes_key, iv)
        steps.append({"label": "Paper decrypted with AES", "ok": True})
    except Exception:
        steps.append({"label": "Decryption failed - the stored paper "
                               "could not be opened", "ok": False})
        return "Tampered", steps, None

    store = load_store()
    teacher = find_user(store, paper["sender"])
    hash_ok = hashlib.sha256(plain).hexdigest() == paper["sha256"]
    sig_ok = False
    if teacher and teacher.get("elgamal_public"):
        elg_pub = strs_to_ints(teacher["elgamal_public"])
        hash_int = int.from_bytes(hashlib.sha256(plain).digest(), "big")
        sig_ok = elgamal.verify(hash_int, int(paper["signature"]["r"]),
                                int(paper["signature"]["s"]), elg_pub)
    if hash_ok and sig_ok:
        steps.append({"label": "Hash matches and ElGamal signature is valid",
                      "ok": True})
        return "Verified", steps, plain
    steps.append({"label": "Hash or ElGamal signature check FAILED",
                  "ok": False})
    return "Tampered", steps, None


@app.route("/controller")
@login_required("Exam Controller")
def controller(user):
    store = load_store()
    rows = []
    for paper in store["papers"]:
        if paper["receiver"] != user["username"]:
            continue
        status, _, _ = verify_paper(paper, user)
        rows.append({"paper": paper, "status": status})
    return render_template("controller.html", user=user, rows=rows)


@app.route("/controller/open/<paper_id>")
@login_required("Exam Controller")
def controller_open(user, paper_id):
    store = load_store()
    paper = next((p for p in store["papers"] if p["id"] == paper_id), None)
    if paper is None or paper["receiver"] != user["username"]:
        flash("Paper not found.")
        return redirect(url_for("controller"))
    status, steps, plain = verify_paper(paper, user)
    return render_template("open_paper.html", user=user, paper=paper,
                           status=status, steps=steps,
                           content=(plain.decode("utf-8", errors="replace")
                                    if plain is not None and status == "Verified"
                                    else None))


@app.route("/controller/tamper/<paper_id>", methods=["POST"])
@login_required("Exam Controller")
def controller_tamper(user, paper_id):
    """TEST ACTION: copy a stored paper and flip ONE byte in the copy, so a
    genuine Tampered case can be demonstrated. The original is untouched."""
    store = load_store()
    paper = next((p for p in store["papers"] if p["id"] == paper_id), None)
    if paper is None or paper["receiver"] != user["username"]:
        flash("Paper not found.")
        return redirect(url_for("controller"))
    src = os.path.join(PAPERS_DIR, paper["enc_file"])
    with open(src, "rb") as f:
        data = bytearray(f.read())
    mid = len(data) // 2
    data[mid] ^= 0xFF  # flip one byte in the COPY
    new_id = secrets.token_hex(6)
    enc_name = f"{new_id}.enc"
    with open(os.path.join(PAPERS_DIR, enc_name), "wb") as f:
        f.write(bytes(data))
    copy = dict(paper)
    copy.update({"id": new_id, "enc_file": enc_name,
                 "filename": paper["filename"] + " (tampered copy)",
                 "tampered_copy": True})
    store["papers"].append(copy)
    save_store(store)
    flash("Test action done: a copy with one flipped byte was created.")
    return redirect(url_for("controller"))


# --------------------------------------------------------------------------
# Screen 4: Attacker view + attack
# --------------------------------------------------------------------------

@app.route("/attacker")
@login_required("Attacker")
def attacker_view(user):
    store = load_store()
    papers = store["papers"]
    selected = None
    pid = request.args.get("paper")
    if pid:
        selected = next((p for p in papers if p["id"] == pid), None)
    elif papers:
        selected = papers[0]
    detail = None
    if selected:
        receiver = find_user(store, selected["receiver"])
        with open(os.path.join(PAPERS_DIR, selected["enc_file"]), "rb") as f:
            enc_hex = f.read().hex()
        detail = {
            "paper": selected,
            "enc_paper_hex": enc_hex,
            "enc_paper_bytes": len(enc_hex) // 2,
            "receiver_name": receiver["name"] if receiver else "?",
            "n_bits": receiver["rsa_bits"] if receiver else 0,
            "e": int(receiver["rsa_public"]["e"]) if receiver else 0,
            "n_hex": format(int(receiver["rsa_public"]["n"]), "x") if receiver else "",
        }
    return render_template("attacker.html", user=user, papers=papers,
                           detail=detail, attacks=store.get("attacks", []),
                           result=session.pop("attack_result", None))


@app.route("/attacker/attack/<paper_id>", methods=["POST"])
@login_required("Attacker")
def attacker_attack(user, paper_id):
    store = load_store()
    paper = next((p for p in store["papers"] if p["id"] == paper_id), None)
    if paper is None:
        flash("Paper not found.")
        return redirect(url_for("attacker_view"))
    receiver = find_user(store, paper["receiver"])
    n = int(receiver["rsa_public"]["n"])
    e = int(receiver["rsa_public"]["e"])
    with open(os.path.join(PAPERS_DIR, paper["enc_file"]), "rb") as f:
        enc_paper = f.read()
    blocks = [int(b) for b in paper["enc_key_blocks"]]
    res = attacker.attack_paper(n, e, blocks, paper["block_size"], enc_paper,
                                bytes.fromhex(paper["iv_hex"]),
                                time_limit=60.0)
    res["target_name"] = receiver["name"]
    res["paper_id"] = paper_id
    res["filename"] = paper["filename"]
    store.setdefault("attacks", []).append({
        "target_name": receiver["name"],
        "n_bits": res["n_bits"],
        "factored": res["factored"],
        "divisions": res["divisions"],
        "elapsed": res["factor_elapsed"],
        "result": "Broken" if res["factored"] else "Secure",
    })
    save_store(store)
    session["attack_result"] = res
    return redirect(url_for("attacker_view", paper=paper_id))


if __name__ == "__main__":
    os.makedirs(PRIVATE_DIR, exist_ok=True)
    os.makedirs(PAPERS_DIR, exist_ok=True)
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
