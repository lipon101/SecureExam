"""Re-take only screenshot 08 (real-key attack, 60 s) with a long timeout."""
import json
import os

from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:5000"
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "..", "screenshots")

with open(os.path.join(HERE, "..", "data", "store.json")) as f:
    store = json.load(f)
users = {u["name"]: u for u in store["users"]}
real_paper = next(p for p in store["papers"]
                  if p["receiver"] == users["Exam Controller"]["username"]
                  and not p["tampered_copy"])

with sync_playwright() as pw:
    browser = pw.chromium.launch()
    ctx = browser.new_context(viewport={"width": 1280, "height": 900},
                              device_scale_factor=2)
    page = ctx.new_page()
    page.goto(f"{BASE}/login")
    page.select_option("#username", value=users["The Attacker"]["username"])
    page.fill("#password", "attacker123")
    page.click("button[type=submit]")
    page.wait_for_load_state("networkidle")
    page.goto(f"{BASE}/attacker?paper={real_paper['id']}")
    page.wait_for_selector("text=Intercepted:")
    page.click("button:has-text('Try to break')", timeout=150000)
    page.wait_for_selector("#attack-result", timeout=30000)
    page.screenshot(path=os.path.join(OUT, "08_attack_real.png"),
                    full_page=True)
    print("saved 08_attack_real.png")
    browser.close()
