"""Capture dashboard screenshots from a running stack (demo mode recommended).

    FORENSIGHT_DEMO_MODE=true uvicorn app.main:app &  streamlit run app/dashboard/Home.py &
    python -m lab.screenshots --password <admin password> [--channel msedge]

Requires `pip install playwright` (uses an installed Chrome/Edge via --channel, or
`playwright install chromium`). Images go to docs/assets/.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from playwright.sync_api import sync_playwright

OUT = Path(__file__).resolve().parents[1] / "docs" / "assets"
PAGES = ["Overview", "Alerts", "Incidents", "Evidence", "Threat intel"]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8501")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", required=True)
    ap.add_argument("--channel", default=None)
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(channel=a.channel)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.goto(a.url)
        page.get_by_label("Username").fill(a.user)
        page.get_by_role("textbox", name="Password").fill(a.password)
        page.get_by_role("button", name="Sign in").click()
        page.get_by_text("Signed in as").wait_for(timeout=30_000)
        for name in PAGES:
            page.locator("section[data-testid='stSidebar']").get_by_text(name, exact=True).click()
            page.wait_for_timeout(3500)
            page.screenshot(path=str(OUT / f"{name.lower().replace(' ', '_')}.png"), full_page=True)
            print("saved", name)
        browser.close()


if __name__ == "__main__":
    main()
