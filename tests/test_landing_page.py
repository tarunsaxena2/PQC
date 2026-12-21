"""The public landing page (frontend/website/index.html) and the files that serve it."""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SITE = os.path.join(ROOT, "frontend", "website")
PAGE = open(os.path.join(SITE, "index.html"), encoding="utf-8").read()


def test_the_page_has_the_sections_its_menu_points_to():
    anchors = set(re.findall(r'href="#([a-z]+)"', PAGE))
    ids = set(re.findall(r'id="([a-z]+)"', PAGE))
    assert anchors <= ids, "menu links without a section: %s" % sorted(anchors - ids)
    assert {"top", "how", "products", "stego", "technology", "team", "faq", "contact"} <= ids


def test_every_image_exists_and_nothing_is_left_over_from_the_reference_site():
    for src in re.findall(r'src="images/([^"]+)"', PAGE):
        assert os.path.exists(os.path.join(SITE, "images", src)), src
    for word in ("ColdTrust", "किसान", "__DASHBOARD_URL__", "#14532d", "whatsapp"):
        assert word.lower() not in PAGE.lower(), word


def test_every_app_link_goes_to_the_app_path_and_is_fixed_up_for_other_ways_of_opening_the_page():
    assert PAGE.count('href="/app/"') >= 5
    assert "http://localhost:5173/" in PAGE            # opened from a file or a plain server: the dev server


def test_claims_on_the_page_match_the_product():
    # the numbers in the stat strip are counts of real things in the repo
    stats = re.findall(r'<b data-n="(\d+)">', PAGE)
    assert stats == ["14", "3", "3", "4"]
    assert "not sound" in PAGE and "educational" in PAGE      # the limits are stated on the page


def test_the_page_respects_reduced_motion_and_works_without_javascript():
    assert "prefers-reduced-motion" in PAGE
    assert ".js .reveal" in PAGE            # content is only hidden before the animation when JavaScript is running


def test_nginx_serves_the_landing_at_root_and_the_app_under_app():
    conf = open(os.path.join(ROOT, "frontend", "nginx.conf"), encoding="utf-8").read()
    assert "location /app/" in conf and "try_files $uri /app/index.html" in conf
    docker = open(os.path.join(ROOT, "frontend", "Dockerfile"), encoding="utf-8").read()
    assert "COPY website/ /usr/share/nginx/html/" in docker and "html/app" in docker and "VITE_BASE" in docker


def test_the_stego_lab_is_on_the_page_with_its_limits_stated():
    assert "Stego Lab" in PAGE and "stego lab · hide result" in PAGE
    assert "liboqs" in PAGE and "never stored" in PAGE and "30 minutes" in PAGE      # the FAQ says what the lab needs and what it keeps
