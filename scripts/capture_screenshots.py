#!/usr/bin/env python3
"""Capture dashboard screenshots for the docs (needs `pip install playwright` + a Chromium build).

Starts nothing itself: run `python scripts/serve.py` first, then this script.
"""
import argparse
import asyncio
from pathlib import Path

from playwright.async_api import async_playwright

OUT = Path(__file__).resolve().parents[1] / "docs" / "images"


async def main(url: str, chromium: str | None) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    async with async_playwright() as p:
        browser = await p.chromium.launch(executable_path=chromium) if chromium else await p.chromium.launch()
        page = await browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
        await page.goto(url)
        await page.wait_for_timeout(600)
        await page.select_option("#strategy", "policy")
        await page.select_option("#speed", "16")
        await page.click("#btn-start")
        await page.wait_for_function("parseFloat(document.querySelector('#clock').textContent) > 74", timeout=60000)
        await page.click("#btn-stop")
        await page.wait_for_timeout(700)
        await page.screenshot(path=OUT / "dashboard_live.png")
        await page.click("#tab-eval")
        await page.wait_for_timeout(1500)
        await page.screenshot(path=OUT / "dashboard_evaluation.png")
        await page.click("#tab-analyze")
        await page.click("#presets button:nth-child(6)")
        await page.wait_for_timeout(700)
        await page.screenshot(path=OUT / "dashboard_analyzer.png")
        await browser.close()
    print("screenshots ->", OUT)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("--chromium", default=None, help="path to a Chromium executable (optional)")
    a = ap.parse_args()
    asyncio.run(main(a.url, a.chromium))
