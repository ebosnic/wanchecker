#!/usr/bin/env python3
"""Read-only RAK NetTest history diagnostics. Never starts a test."""
import argparse
import json
import os
import shutil
from pathlib import Path
from urllib.parse import urlsplit

from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait


def safe_url(value):
    try:
        url = urlsplit(value)
        if url.scheme in ("https", "http"):
            return f"{url.scheme}://{url.hostname}"
        return url.scheme or "(relative URL)"
    except ValueError:
        return "(invalid URL)"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path, required=True,
                        help="Existing private Chromium profile, outside the repository")
    args = parser.parse_args()
    profile = args.profile.expanduser().resolve()
    if not profile.is_dir():
        parser.error("Existing profile not found")
    if os.geteuid() == 0:
        parser.error("Run as an unprivileged user")
    chromium = shutil.which("chromium") or shutil.which("chromium-browser")
    driver = shutil.which("chromedriver")
    if not chromium or not driver:
        parser.error("Chromium and chromedriver must be installed")
    options = webdriver.ChromeOptions()
    options.binary_location = chromium
    options.add_argument("--headless")
    options.add_argument("--window-size=1280,1024")
    options.add_argument(f"--user-data-dir={profile}")
    options.set_capability("goog:loggingPrefs", {"browser": "ALL", "performance": "ALL"})
    with webdriver.Chrome(service=Service(driver), options=options) as browser:
        browser.set_page_load_timeout(60)
        browser.get("https://nettest.rak.ba/history")
        WebDriverWait(browser, 30).until(
            lambda d: d.execute_script("return document.readyState") == "complete"
            and len(d.find_element(By.TAG_NAME, "body").text) > 100
        )
        # Allow asynchronous history requests to finish, without clicking anything.
        import time
        time.sleep(8)
        print("=== RAK HISTORY (may contain private measurement data) ===")
        print(browser.find_element(By.TAG_NAME, "body").text)
        print("\n=== HISTORY TABLES ===")
        for table in browser.find_elements(By.TAG_NAME, "table"):
            print(table.text)
        print("\n=== RESULT LINK COUNT ===")
        links = [e.get_attribute("href") or "" for e in browser.find_elements(By.TAG_NAME, "a")]
        print(sum("/open-data-results/" in link or "/history/" in link for link in links))
        print("\n=== BROWSER CAPABILITIES ===")
        print(json.dumps(browser.execute_script("""
            return {secureContext: isSecureContext, webSocket: typeof WebSocket,
                    webWorker: typeof Worker, online: navigator.onLine,
                    userAgent: navigator.userAgent};
        """), indent=2))
        print("\n=== BROWSER LOG (private; redact before sharing) ===")
        for entry in browser.get_log("browser"):
            print(entry["level"], entry["message"])
        print("\n=== FAILED NETWORK REQUESTS ===")
        requests = {}
        for entry in browser.get_log("performance"):
            event = json.loads(entry["message"])["message"]
            method = event.get("method")
            params = event.get("params", {})
            request_id = params.get("requestId")
            if method == "Network.requestWillBeSent":
                requests[request_id] = safe_url(params.get("request", {}).get("url", ""))
            elif method == "Network.loadingFailed":
                print(requests.get(request_id, "(unknown origin)"), params.get("errorText"), params.get("blockedReason", ""))
            elif method == "Network.responseReceived":
                response = params.get("response", {})
                if response.get("status", 0) >= 400:
                    print(safe_url(response.get("url", "")), response.get("status"))
    print("\nNo consent or measurement buttons clicked.")


if __name__ == "__main__":
    main()
