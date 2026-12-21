"""
HTTP probing + URL status check merged
"""
from __future__ import annotations

import asyncio
import json
import os
import tempfile
import time
from typing import AsyncIterator, Optional

import httpx as httpx_client

from app.models import ScanConfig
from app.tools.base import RawResult, RateLimiter, run_cmd_streaming, which


def _extract_title(html: str) -> str:
    import re
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    return match.group(1).strip()[:200] if match else ""


async def _check_one(client: httpx_client.AsyncClient, url: str, rate: RateLimiter) -> RawResult | None:
    await rate.wait()
    start_time = time.time()
    try:
        resp = await client.get(url, timeout=10, follow_redirects=True)
        response_time = time.time() - start_time
        return RawResult(
            type="http_service",
            value=url,
            source="http_probe",
            meta={
                "status_code": resp.status_code,
                "content_length": len(resp.content or b""),
                "title": _extract_title(resp.text or ""),
                "server": resp.headers.get("server", ""),
                "response_time_ms": round(response_time * 1000, 2),
                "final_url": str(resp.url),
                "redirected": str(resp.url) != url,
                "content_type": resp.headers.get("content-type", ""),
            },
        )
    except Exception as e:
        return RawResult(
            type="http_service",
            value=url,
            source="http_probe",
            meta={
                "status_code": 0,
                "error": str(e),
                "content_length": 0,
            },
        )


async def _resolve_url(client: httpx_client.AsyncClient, host: str, rate: RateLimiter) -> RawResult | None:
    if "://" in host:
        return await _check_one(client, host, rate)

    # Run HTTPS and HTTP in parallel — pick the first non-zero
    https_task = asyncio.create_task(_check_one(client, f"https://{host}", rate))
    http_task = asyncio.create_task(_check_one(client, f"http://{host}", rate))

    done, pending = await asyncio.wait(
        {https_task, http_task}, return_when=asyncio.FIRST_COMPLETED
    )
    results: dict[str, RawResult | None] = {}
    for t in done:
        results["https" if t is https_task else "http"] = t.result()

    if pending:
        done2, pending2 = await asyncio.wait(pending, timeout=3)
        for t in done2:
            results["https" if t is https_task else "http"] = t.result()
        for t in pending2:
            t.cancel()
        if pending2:
            await asyncio.gather(*pending2, return_exceptions=True)

    https_result = results.get("https")
    http_result = results.get("http")
    if https_result and https_result.meta.get("status_code", 0) not in (0, None):
        return https_result
    if http_result and http_result.meta.get("status_code", 0) not in (0, None):
        return http_result
    return https_result or http_result


async def _via_python(urls: list[str], rate: RateLimiter) -> AsyncIterator[RawResult]:
    """Concurrent Python httpx fallback."""
    sem = asyncio.Semaphore(20)
    async with httpx_client.AsyncClient(verify=False, timeout=10) as client:
        async def process_one(url: str):
            async with sem:
                return await _resolve_url(client, url, rate)

        tasks = [asyncio.create_task(process_one(u)) for u in urls]
        try:
            for task in asyncio.as_completed(tasks):
                try:
                    result = await task
                except Exception:
                    continue
                if result:
                    yield result
        finally:
            for t in tasks:
                if not t.done():
                    t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)


async def _via_httpx_cli(urls: list[str], scan_id: Optional[int] = None) -> AsyncIterator[RawResult]:
    """Streaming ProjectDiscovery httpx CLI."""
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt") as f:
        f.write("\n".join(urls))
        path = f.name

    try:
        async for line in run_cmd_streaming([
            "httpx",
            "-l", path,
            "-json", "-silent",
            "-title", "-server",
            "-status-code", "-content-length",
            "-response-time", "-follow-redirects",
            "-timeout", "8",
            "-retries", "0",
            "-no-color",
        ], timeout=90, scan_id=scan_id):
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue

            status_code = obj.get("status_code")
            if status_code is not None:
                status_code = int(status_code)

            yield RawResult(
                type="http_service",
                value=obj.get("url", obj.get("input", "")),
                source="http_probe",
                meta={
                    "status_code": status_code,
                    "content_length": obj.get("content_length", 0),
                    "title": obj.get("title", ""),
                    "server": obj.get("webserver", ""),
                    "response_time_ms": obj.get("response_time", 0),
                    "final_url": obj.get("url", ""),
                    "redirected": obj.get("redirected", False),
                    "content_type": obj.get("content_type", ""),
                },
            )
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


async def run(config: ScanConfig, urls: list[str], scan_id: Optional[int] = None) -> AsyncIterator[RawResult]:
    if not urls:
        print("[HTTP Probe] No URLs provided")
        return

    print(f"[HTTP Probe] Checking {len(urls)} URLs")
    seen: set[str] = set()

    if which("httpx", verify_contains="projectdiscovery"):
        try:
            async for result in _via_httpx_cli(urls, scan_id=scan_id):
                seen.add(result.value)
                yield result
            return
        except Exception as e:
            print(f"[HTTP Probe] httpx CLI failed: {e}, falling back to Python")
            remaining = [u for u in urls if u not in seen]
            if not remaining:
                return
            urls = remaining

    rate = RateLimiter(config.rate_limit_per_sec)
    async for result in _via_python(urls, rate):
        yield result
