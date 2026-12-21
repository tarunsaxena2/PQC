"""
take_screenshots.py - screenshots of every page for the report (Week 4, Day 4).

Needs a running stack and Playwright:
    pip install playwright && python -m playwright install chromium
    python -m backend.seed                       # demo account and a finished sample scan
    uvicorn backend.main:app &                   # API at :8000
    (cd frontend && npm run dev) &               # app at :5173
    python tools/take_screenshots.py             # writes docs/screenshots/*.png

The landing page is photographed from the file frontend/website/index.html. Nothing here changes any data except one extra
scan that it uploads to reach the Migrate and History pages with real content.
"""
import io
import os
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "screenshots")
APP = os.environ.get("PQC_APP_URL", "http://127.0.0.1:5173")
EMAIL, PASSWORD = os.environ.get("PQC_DEMO_EMAIL", "demo@example.com"), os.environ.get("PQC_DEMO_PASSWORD", "correct horse")
PASSPHRASE = "correct horse battery"
SAMPLE = {"keys.py": "from Crypto.PublicKey import RSA\n\n\ndef make():\n    return RSA.generate(2048)\n",
          "hashing.py": "import hashlib\n\n\ndef hash_password(password):\n    return hashlib.sha1(password.encode()).hexdigest()\n"}


def _tone(path):
    """A two-second 8 kHz WAV to hide as the secret audio, so the Compare page can show all three audios."""
    import wave
    import numpy as np
    t = np.arange(16000) / 8000
    x = (9000 * np.sin(2 * np.pi * 440 * t) + 4000 * np.sin(2 * np.pi * 660 * t)).astype(np.int16)
    with wave.open(path, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(8000); w.writeframes(x.tobytes())


def _zip(path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in SAMPLE.items():
            z.writestr(name, text)
    open(path, "wb").write(buf.getvalue())


def main():
    from playwright.sync_api import sync_playwright
    os.makedirs(OUT, exist_ok=True)
    tmp_zip = os.path.join(OUT, "_sample.zip")
    tmp_tone = os.path.join(OUT, "_tone.wav")
    _zip(tmp_zip)
    _tone(tmp_tone)
    shots = []

    def shot(page, name, full=False):
        path = os.path.join(OUT, name + ".png")
        page.screenshot(path=path, full_page=full)
        shots.append(name)

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 860})
        site = "file://" + os.path.join(ROOT, "frontend", "website", "index.html")
        page.goto(site); page.wait_for_timeout(500); shot(page, "00-landing-top")
        page.evaluate("window.scrollTo(0, document.querySelector('#products').offsetTop)"); page.wait_for_timeout(300); shot(page, "01-landing-products")
        page.goto(APP + "/login"); page.wait_for_timeout(500); shot(page, "02-login")
        page.fill("input[name=email]", EMAIL); page.fill("input[name=password]", PASSWORD); page.click("button[type=submit]"); page.wait_for_timeout(1500)
        shot(page, "03-dashboard", full=True)
        page.click("text=New scan >> nth=0"); page.wait_for_timeout(600); shot(page, "04-new-scan")
        page.set_input_files("input[type=file]", tmp_zip); page.click("text=Upload and scan"); page.wait_for_timeout(6000); shot(page, "05-scan-done")
        page.click("nav >> text=Dashboard"); page.wait_for_timeout(1500); shot(page, "06-dashboard-after-scan", full=True)
        page.click("nav >> text=Projects"); page.wait_for_timeout(900); shot(page, "07-projects")
        page.click("nav >> text=Dashboard"); page.wait_for_timeout(1200)
        page.click("text=Open findings"); page.wait_for_timeout(1200); shot(page, "08-findings", full=True)
        page.click("table tbody tr >> nth=0"); page.wait_for_timeout(1000); shot(page, "09-finding-detail", full=True)
        page.go_back(); page.wait_for_timeout(600)
        page.click("nav >> text=Migrate"); page.wait_for_timeout(2500); shot(page, "10-migrate-dry-run", full=True)
        page.click("nav >> text=Roadmap"); page.wait_for_timeout(1200); shot(page, "11-roadmap", full=True)
        page.click("nav >> text=Reports"); page.wait_for_timeout(800); shot(page, "12-reports")
        page.click("nav >> text=Dashboard"); page.wait_for_timeout(1000)
        page.click("text=Full history"); page.wait_for_timeout(1000); shot(page, "13-history")
        page.click("nav >> text=ML-KEM demo"); page.wait_for_timeout(400); page.click("text=Run KeyGen, Encaps, Decaps"); page.wait_for_timeout(2500); shot(page, "14-mlkem-demo", full=True)
        # ---- Stego Lab
        page.click("nav >> text=Overview"); page.wait_for_timeout(1800); shot(page, "17-stego-overview", full=True)
        page.click("nav >> text=Hide in audio"); page.wait_for_timeout(1500)
        page.fill("textarea[placeholder='Type the message to hide']", "Hello from the Stego Lab: this sentence is hidden in the audio.")
        page.fill("input[type=password]", PASSPHRASE); page.wait_for_timeout(900); shot(page, "18-stego-hide-form", full=True)
        page.click("text=Hide the message"); page.wait_for_selector("text=Message hidden", timeout=30000); page.wait_for_timeout(1000); shot(page, "19-stego-hide-result", full=True)
        page.get_by_role("tab", name="Sender keys").click(); page.wait_for_timeout(400); shot(page, "20-stego-hide-keys", full=True)
        page.click("a:has-text('Decrypt and measure')"); page.wait_for_timeout(800)
        page.fill("input[type=password]", PASSPHRASE); page.click("button:has-text('Decrypt and measure')"); page.wait_for_selector("text=Hidden message", timeout=30000); page.wait_for_timeout(1500)
        shot(page, "21-stego-decrypt", full=True)
        page.get_by_role("tab", name="Keys").click(); page.wait_for_timeout(500); shot(page, "22-stego-decrypt-keys", full=True)
        page.get_by_role("tab", name="Security tests").click(); page.wait_for_timeout(500); shot(page, "23-stego-decrypt-security", full=True)
        page.click("nav >> text=Hide in audio"); page.wait_for_timeout(1200)
        page.get_by_role("tab", name="File").click(); page.wait_for_timeout(300)
        page.set_input_files("input[type=file]", tmp_tone); page.fill("input[type=password]", PASSPHRASE); page.wait_for_timeout(800)
        page.click("text=Hide the message"); page.wait_for_selector("text=Message hidden", timeout=30000); page.wait_for_timeout(800)
        page.click("nav >> text=Compare 3 audios"); page.wait_for_timeout(1000)
        page.fill("input[type=password]", PASSPHRASE); page.click("button:has-text('Compare')"); page.wait_for_selector("text=Listen", timeout=30000); page.wait_for_timeout(1800)
        shot(page, "24-stego-compare", full=True)
        page.get_by_role("tab", name="Charts").click(); page.wait_for_timeout(1200); shot(page, "25-stego-compare-charts", full=True)
        page.click("nav >> text=Dashboard"); page.wait_for_timeout(1800); shot(page, "26-dashboard-with-stego", full=True)
        mobile = browser.new_page(viewport={"width": 390, "height": 800})
        mobile.goto(site); mobile.wait_for_timeout(500); shot(mobile, "15-landing-mobile")
        page.goto(site); page.wait_for_timeout(600); page.evaluate("window.scrollTo(0, document.querySelector('#stego').offsetTop - 100)"); page.wait_for_timeout(700); shot(page, "27-landing-stego")
        mdash = browser.new_page(viewport={"width": 390, "height": 800})
        mdash.goto(APP + "/login"); mdash.fill("input[name=email]", EMAIL); mdash.fill("input[name=password]", PASSWORD); mdash.click("button[type=submit]"); mdash.wait_for_timeout(1500)
        shot(mdash, "16-dashboard-mobile")
        browser.close()
    os.remove(tmp_zip)
    os.remove(tmp_tone)
    print("wrote %d screenshots to %s" % (len(shots), OUT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
