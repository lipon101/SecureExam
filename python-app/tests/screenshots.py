"""Capture REAL screenshots of the running SecureExam app with Playwright.
The server must already be running on http://127.0.0.1:5000.
Run: venv/bin/python -m tests.screenshots
"""
import json
import os

from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:5000"
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "..", "screenshots")
SAMPLE = os.path.join(HERE, "..", "..", "sample_paper.txt")
os.makedirs(OUT, exist_ok=True)

with open(os.path.join(HERE, "..", "data", "store.json")) as f:
    store = json.load(f)
users = {u["name"]: u for u in store["users"]}
papers = store["papers"]
real_paper = next(p for p in papers
                  if p["receiver"] == users["Exam Controller"]["username"]
                  and not p["tampered_copy"])
test_paper = next(p for p in papers
                  if p["receiver"] == users["Test Controller"]["username"]
                  and not p["tampered_copy"])


def shot(page, name, full=True):
    path = os.path.join(OUT, name)
    page.screenshot(path=path, full_page=full)
    print("saved", name)


def login(page, name, password):
    page.goto(f"{BASE}/login")
    page.select_option("#username", value=users[name]["username"])
    page.fill("#password", password)
    page.click("button[type=submit]")
    page.wait_for_load_state("networkidle")


with sync_playwright() as pw:
    browser = pw.chromium.launch()
    ctx = browser.new_context(viewport={"width": 1280, "height": 900},
                              device_scale_factor=2)
    page = ctx.new_page()

    # 01 - Register a fresh teacher: real key generation confirmations
    page.goto(f"{BASE}/register")
    page.fill("#name", "B. Teacher")
    page.select_option("#role", label="Teacher")
    page.fill("#password", "teacher456")
    page.click("button[type=submit]")
    page.wait_for_selector("#key-result")
    shot(page, "01_register.png")

    # 02 - Teacher upload with the live step checklist
    login(page, "A. Teacher", "teacher123")
    page.goto(f"{BASE}/teacher")
    page.set_input_files("#paper", SAMPLE)
    page.select_option("#receiver",
                       value=users["Exam Controller"]["username"])
    page.click("button[type=submit]")
    page.wait_for_selector("#upload-result")
    shot(page, "02_upload_steps.png")

    # 03 - Controller list with Verified and Tampered rows
    login(page, "Exam Controller", "controller123")
    page.goto(f"{BASE}/controller")
    page.wait_for_selector("text=Received papers")
    shot(page, "03_controller_list.png")

    # 04 - Controller opening a paper, all steps ticked
    page.goto(f"{BASE}/controller/open/{real_paper['id']}")
    page.wait_for_selector("#paper-content")
    shot(page, "04_open_verified.png")

    # 05 - The opened paper content itself
    el = page.locator("#paper-content")
    el.scroll_into_view_if_needed()
    el.screenshot(path=os.path.join(OUT, "05_opened_paper.png"))
    print("saved 05_opened_paper.png")

    # 06 - Attacker view, test-key paper intercepted
    login(page, "The Attacker", "attacker123")
    page.goto(f"{BASE}/attacker?paper={test_paper['id']}")
    page.wait_for_selector("text=Intercepted:")
    shot(page, "06_attacker_view.png")

    # 07 - Attack on the TEST key: broken end to end
    page.click("button:has-text('Try to break')")
    page.wait_for_selector("#attack-result", timeout=30000)
    page.wait_for_selector("#recovered-paper")
    shot(page, "07_attack_test.png")

    # 08 - Attack on the REAL key: 60 s hard stop, not factored
    page.goto(f"{BASE}/attacker?paper={real_paper['id']}")
    page.wait_for_selector("text=Intercepted:")
    page.click("button:has-text('Try to break')", timeout=150000)
    page.wait_for_selector("#attack-result", timeout=120000)
    shot(page, "08_attack_real.png")

    browser.close()
print("ALL SCREENSHOTS DONE")
