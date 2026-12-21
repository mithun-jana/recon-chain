"""
Screenshotting (CLI-first, Python fallback).
"""
from __future__ import annotations

import asyncio
import functools
import hashlib
import logging
import os
import subprocess
from typing import AsyncIterator, Optional

from app.models import ScanConfig
from app.tools.base import RawResult, register_process, deregister_process

logger = logging.getLogger("recon.screenshot")

SCREENSHOT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "screenshots")
MAX_CONCURRENT = 5


def _normalize_url(url: str) -> str:
    u = (url or "").strip()
    if not u:
        return u
    if "://" in u:
        return u
    if ":" in u and not u.startswith("["):
        host, _, port = u.rpartition(":")
        if port.isdigit():
            if port in ("443", "8443", "9443"):
                return f"https://{u}"
            return f"http://{u}"
    return f"https://{u}"


@functools.lru_cache(maxsize=1)
def _check_cli_installed() -> bool:
    try:
        result = subprocess.run(["playwright", "--version"], capture_output=True, text=True, timeout=5)
        return result.returncode == 0
    except Exception:
        return False


@functools.lru_cache(maxsize=1)
def _supports_wait_until() -> bool:
    try:
        result = subprocess.run(["playwright", "screenshot", "--help"], capture_output=True, text=True, timeout=5)
        return "--wait-until" in result.stdout
    except Exception:
        return False


@functools.lru_cache(maxsize=1)
def _supports_ignore_https_errors() -> bool:
    try:
        result = subprocess.run(["playwright", "screenshot", "--help"], capture_output=True, text=True, timeout=5)
        return "--ignore-https-errors" in result.stdout
    except Exception:
        return False


async def _via_cli(url: str, output_path: str, scan_id: Optional[int] = None) -> tuple[bool, int, str]:
    try:
        is_js = url.endswith(".js") or ".js?" in url
        timeout_sec = 8 if is_js else 25
        cmd = [
            "playwright", "screenshot", url, output_path,
            "--full-page", "--timeout", str(timeout_sec * 1000),
        ]
        if _supports_wait_until():
            cmd += ["--wait-until", "load"]
        if _supports_ignore_https_errors():
            cmd.append("--ignore-https-errors")

        logger.info("screenshot: CLI %s", " ".join(cmd))
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        register_process(scan_id, proc)
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec + 10)
        finally:
            deregister_process(scan_id, proc)

        if proc.returncode == 0 and os.path.exists(output_path) and os.path.getsize(output_path) > 0:
            return True, 200, ""
        err_text = stderr.decode(errors="ignore")
        if "ERR_NAME_NOT_RESOLVED" not in err_text:
            logger.warning("screenshot: CLI failed for %s: %s", url, err_text[:300])
        return False, 0, err_text
    except asyncio.TimeoutError:
        return False, 408, "Timeout"
    except Exception as e:
        logger.exception("screenshot: CLI exception for %s", url)
        return False, 0, str(e)


async def _via_python(url: str, output_path: str) -> tuple[bool, int, str]:
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        return False, 0, "Playwright not installed"

    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            page = await browser.new_page(ignore_https_errors=True)
            try:
                response = None
                try:
                    response = await page.goto(url, timeout=25000, wait_until="load")
                except Exception:
                    try:
                        response = await page.goto(url, timeout=25000, wait_until="commit")
                    except Exception as e2:
                        return False, 0, f"goto failed: {e2}"

                if response and response.status >= 400:
                    return False, response.status, f"HTTP {response.status}"

                await page.wait_for_timeout(1500)
                await page.screenshot(path=output_path, full_page=True, timeout=30000)
                return True, response.status if response else 200, ""
            finally:
                await browser.close()
    except Exception as e:
        return False, 0, f"playwright error: {e}"


async def run(config: ScanConfig, urls: list[str], scan_id: Optional[int] = None) -> AsyncIterator[RawResult]:
    if not urls:
        return

    os.makedirs(SCREENSHOT_DIR, exist_ok=True)
    cli_installed = _check_cli_installed()
    logger.info("screenshot: %s", "CLI+py-fallback" if cli_installed else "Python only")

    semaphore = asyncio.Semaphore(MAX_CONCURRENT)

    async def process_one(original_url: str):
        async with semaphore:
            full_url = _normalize_url(original_url)
            url_hash = hashlib.md5(full_url.encode()).hexdigest()
            fname = f"{url_hash}.png"
            path = os.path.join(SCREENSHOT_DIR, fname)
            logger.info("screenshot: taking %s", full_url)

            try:
                source = "playwright-cli"
                if cli_installed:
                    success, status_code, error = await _via_cli(full_url, path, scan_id=scan_id)
                    if not success:
                        logger.info("screenshot: CLI failed, retrying via Python for %s", full_url)
                        success, status_code, error = await _via_python(full_url, path)
                        source = "playwright-py-fallback"
                else:
                    success, status_code, error = await _via_python(full_url, path)
                    source = "playwright-py"

                if success:
                    with open(path, "rb") as f:
                        phash = hashlib.md5(f.read()).hexdigest()[:12]
                    return RawResult(
                        type="finding",
                        value=original_url,
                        source=source,
                        parent_value=original_url,
                        meta={
                            "screenshot_path": path,
                            "visual_hash": phash,
                            "status_code": status_code,
                            "final_url": full_url,
                        },
                    )
                logger.warning("screenshot: FAILED for %s: %s", full_url, (error or "")[:200])
                return None
            except Exception:
                logger.exception("screenshot: UNEXPECTED error for %s", full_url)
                return None

    tasks = [asyncio.create_task(process_one(u)) for u in urls]
    try:
        for task in asyncio.as_completed(tasks):
            try:
                result = await task
            except Exception:
                logger.exception("screenshot: task raised — skipping")
                continue
            if result:
                yield result
    except asyncio.CancelledError:
        logger.info("screenshot: cancelled — killing pending tasks")
        for t in tasks:
            if not t.done():
                t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()
        if any(not t.done() for t in tasks):
            await asyncio.gather(*tasks, return_exceptions=True)
