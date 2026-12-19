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
SAMPLE = {"keys.py": "from Crypto.PublicKey import RSA\n\n\ndef make():\n    return RSA.generate(2048)\n",
          "hashing.py": "import hashlib\n\n\ndef hash_password(password):\n    return hashlib.sha1(password.encode()).hexdigest()\n"}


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
    _zip(tmp_zip)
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
        page.fill("input[name=email]", EMAIL); page.fill("input[name=password]", PASSWORD); page.click("button[type=submit]"); page.wait_for_timeout(1000)
        shot(page, "03-projects")
        page.click("text=New scan >> nth=0"); page.wait_for_timeout(500); shot(page, "04-new-scan")
        page.set_input_files("input[type=file]", tmp_zip); page.click("text=Upload and scan"); page.wait_for_timeout(6000); shot(page, "05-scan-done")
        page.click("text=View findings"); page.wait_for_timeout(1200); shot(page, "06-findings", full=True)
        page.click("table tbody tr >> nth=0"); page.wait_for_timeout(1000); shot(page, "07-finding-detail", full=True)
        page.go_back(); page.wait_for_timeout(600)
        page.click("a:has-text('Migrate')"); page.wait_for_timeout(2500); shot(page, "08-migrate-dry-run", full=True)
        page.go_back(); page.wait_for_timeout(500)
        page.click("a:has-text('Roadmap')"); page.wait_for_timeout(1200); shot(page, "09-roadmap", full=True)
        page.go_back(); page.wait_for_timeout(500)
        page.click("a:has-text('Reports')"); page.wait_for_timeout(800); shot(page, "10-reports")
        page.go_back(); page.wait_for_timeout(500)
        page.click("a:has-text('History')"); page.wait_for_timeout(1000); shot(page, "11-history")
        page.click("text=ML-KEM demo"); page.wait_for_timeout(400); page.click("text=Run KeyGen, Encaps, Decaps"); page.wait_for_timeout(2500); shot(page, "12-mlkem-demo", full=True)
        mobile = browser.new_page(viewport={"width": 390, "height": 800})
        mobile.goto(site); mobile.wait_for_timeout(500); shot(mobile, "13-landing-mobile")
        browser.close()
    os.remove(tmp_zip)
    print("wrote %d screenshots to %s" % (len(shots), OUT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
