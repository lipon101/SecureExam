"""Full end-to-end test of SecureExam using Flask test clients (real HTTP
request/response cycle through the app). Leaves the demo data in place and
writes the real measured values to ../../e2e_measurements.json.
Run: venv/bin/python -m tests.e2e_test
"""
import io
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.chdir(os.path.join(os.path.dirname(__file__), ".."))

import app as app_module

M = {"accounts": []}
flask_app = app_module.app
flask_app.config["TESTING"] = True

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "..", "sample_paper.txt")
with open(SAMPLE, "rb") as f:
    PAPER_BYTES = f.read()


def register(name, role, password, weak=False):
    c = flask_app.test_client()
    t0 = time.perf_counter()
    data = {"name": name, "role": role, "password": password}
    if weak:
        data["weak_key"] = "yes"
    r = c.post("/register", data=data)
    elapsed = time.perf_counter() - t0
    assert r.status_code == 200, r.status_code
    body = r.get_data(as_text=True)
    assert "RSA key pair generated (primes checked with Miller" in body, body[:500]
    M["accounts"].append({"name": name, "role": role,
                          "test_controller": weak,
                          "register_seconds": round(elapsed, 3)})
    print(f"registered {name} ({role}{', weak' if weak else ''}) in {elapsed:.2f}s")
    return c


def upload(client, receiver_username, filename="CSE446_Final_Paper.txt"):
    r = client.post("/teacher/upload",
                    data={"receiver": receiver_username,
                          "paper": (io.BytesIO(PAPER_BYTES), filename)},
                    content_type="multipart/form-data",
                    follow_redirects=True)
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    for step in ("SHA-256 hash computed", "Hash signed with ElGamal",
                 "Paper encrypted with AES", "AES key encrypted with RSA",
                 "Only the encrypted paper is stored"):
        assert step in body, f"missing step: {step}"
    print(f"upload to {receiver_username}: all 5 steps shown")
    return body


def main():
    store = app_module.load_store()
    usernames = {u["name"]: u["username"] for u in store["users"]}

    if "A. Teacher" not in usernames:
        teacher = register("A. Teacher", "Teacher", "teacher123")
    else:
        teacher = flask_app.test_client()
        teacher.post("/login", data={"username": usernames["A. Teacher"],
                                     "password": "teacher123"})
    if "Exam Controller" not in usernames:
        controller = register("Exam Controller", "Exam Controller",
                              "controller123")
    else:
        controller = flask_app.test_client()
        controller.post("/login", data={"username": usernames["Exam Controller"],
                                        "password": "controller123"})
    if "Test Controller" not in usernames:
        test_controller = register("Test Controller", "Exam Controller",
                                   "test1234", weak=True)
    else:
        test_controller = flask_app.test_client()
        test_controller.post("/login", data={"username": usernames["Test Controller"],
                                            "password": "test1234"})
    if "The Attacker" not in usernames:
        attacker_c = register("The Attacker", "Attacker", "attacker123")
    else:
        attacker_c = flask_app.test_client()
        attacker_c.post("/login", data={"username": usernames["The Attacker"],
                                        "password": "attacker123"})

    store = app_module.load_store()
    usernames = {u["name"]: u["username"] for u in store["users"]}
    users = {u["username"]: u for u in store["users"]}
    M["rsa_bits"] = {users[usernames[n]]["name"]: users[usernames[n]]["rsa_bits"]
                     for n in usernames}
    ctrl_user = users[usernames["Exam Controller"]]
    test_user = users[usernames["Test Controller"]]
    M["test_controller_n"] = int(test_user["rsa_public"]["n"])
    M["real_controller_n_bits"] = ctrl_user["rsa_bits"]

    papers = store["papers"]
    real_paper = next((p for p in papers
                       if p["receiver"] == usernames["Exam Controller"]
                       and not p["tampered_copy"]), None)
    test_paper = next((p for p in papers
                       if p["receiver"] == usernames["Test Controller"]
                       and not p["tampered_copy"]), None)
    if real_paper is None:
        upload(teacher, usernames["Exam Controller"])
    if test_paper is None:
        upload(teacher, usernames["Test Controller"])
    store = app_module.load_store()
    real_paper = next(p for p in store["papers"]
                      if p["receiver"] == usernames["Exam Controller"]
                      and not p["tampered_copy"])
    test_paper = next(p for p in store["papers"]
                      if p["receiver"] == usernames["Test Controller"]
                      and not p["tampered_copy"])
    M["real_paper_id"] = real_paper["id"]
    M["test_paper_id"] = test_paper["id"]
    M["test_paper_block_size"] = test_paper["block_size"]
    M["test_paper_num_blocks"] = len(test_paper["enc_key_blocks"])
    M["real_paper_num_blocks"] = len(real_paper["enc_key_blocks"])

    # Controller opens the real paper -> Verified, content identical
    r = controller.get(f"/controller/open/{real_paper['id']}")
    body = r.get_data(as_text=True)
    assert "Verified" in body and "AES key decrypted with RSA (using CRT)" in body
    assert "Hash matches and ElGamal signature is valid" in body
    assert "Miller-Rabin primality test" in body  # sample paper text shown
    print("controller open: Verified, all steps ticked, paper content shown")
    M["controller_open_verified"] = True

    # Tamper: make a flipped-byte copy, list must show Tampered, open refused
    if not any(p["tampered_copy"] for p in store["papers"]):
        controller.post(f"/controller/tamper/{real_paper['id']}")
    store = app_module.load_store()
    tampered = next(p for p in store["papers"] if p["tampered_copy"])
    M["tampered_paper_id"] = tampered["id"]
    r = controller.get("/controller")
    body = r.get_data(as_text=True)
    assert "Verified" in body and "Tampered" in body
    print("controller list: Verified AND Tampered rows shown")
    r = controller.get(f"/controller/open/{tampered['id']}")
    body = r.get_data(as_text=True)
    assert "Tampered" in body and "will not be opened" in body
    assert "Miller-Rabin primality test" not in body
    print("tampered open: refused, content not shown")
    M["tamper_test"] = "Tampered label shown; opening refused"

    # Wrong password rejected
    bad = flask_app.test_client()
    r = bad.post("/login", data={"username": usernames["A. Teacher"],
                                 "password": "wrongpass"},
                 follow_redirects=True)
    assert "Wrong username or password" in r.get_data(as_text=True)
    print("wrong password: rejected")
    M["wrong_password_rejected"] = True

    # Attacker breaks the TEST key end to end
    t0 = time.perf_counter()
    r = attacker_c.post(f"/attacker/attack/{test_paper['id']}",
                        follow_redirects=True)
    M["test_attack_request_seconds"] = round(time.perf_counter() - t0, 3)
    body = r.get_data(as_text=True)
    assert "n factored by trial division" in body, body[-2000:]
    assert "Recovered AES key" in body and "Recovered paper" in body
    assert "CSE 446 - Introduction to Cryptography" in body
    print("attacker vs TEST key: BROKEN, paper recovered")
    store = app_module.load_store()
    last = store["attacks"][-1]
    M["test_attack"] = last
    # Recover p/q/d from a direct module run for RESULTS (same stored values)
    from crypto_core import attacker as atk
    recv = users[test_paper["receiver"]]
    with open(os.path.join(app_module.PAPERS_DIR, test_paper["enc_file"]), "rb") as f:
        enc = f.read()
    res = atk.attack_paper(int(recv["rsa_public"]["n"]),
                           int(recv["rsa_public"]["e"]),
                           [int(b) for b in test_paper["enc_key_blocks"]],
                           test_paper["block_size"], enc,
                           bytes.fromhex(test_paper["iv_hex"]))
    M["test_attack_detail"] = {
        "p": res["p"], "q": res["q"], "phi": res["phi"], "d": res["d"],
        "aes_key_hex": res["aes_key_hex"],
        "factor_seconds": res["factor_elapsed"],
        "divisions": res["divisions"],
        "recovered_paper_matches": res["recovered_paper"].encode() == PAPER_BYTES,
    }
    print(f"test key detail: p={res['p']} q={res['q']} "
          f"factor {res['factor_elapsed']:.3f}s, AES key {res['aes_key_hex']}")

    # Attacker FAILS on the real 2048-bit key (60 s hard stop)
    t0 = time.perf_counter()
    r = attacker_c.post(f"/attacker/attack/{real_paper['id']}",
                        follow_redirects=True)
    elapsed = time.perf_counter() - t0
    body = r.get_data(as_text=True)
    assert "n was NOT factored" in body, body[-2000:]
    assert "SECURE" in body or "Secure" in body
    print(f"attacker vs REAL key: NOT factored after {elapsed:.1f}s")
    store = app_module.load_store()
    M["real_attack"] = store["attacks"][-1]
    M["real_attack_request_seconds"] = round(elapsed, 1)

    out = os.path.join(os.path.dirname(__file__), "..", "..",
                       "e2e_measurements.json")
    with open(out, "w") as f:
        json.dump(M, f, indent=2, default=str)
    print("measurements written to", out)
    print("E2E TEST: ALL PASSED")


if __name__ == "__main__":
    main()
