"""
Directory / content discovery (fuzzing)
"""
from __future__ import annotations

import functools
import json
import os
import re
import shutil
import subprocess as _subprocess
import sys
import asyncio
import tempfile
import logging
from typing import AsyncIterator, Dict, Optional
from urllib.parse import urlparse

from app.models import ScanConfig, FuzzEngine
from app.tools.base import RateLimiter, RawResult, run_cmd_streaming, which
from app.wordlists import load_wordlist_words, get_wordlist_path

logger = logging.getLogger("recon.dir_fuzz")


FEROX_LINE_RE = re.compile(
    r"^(?P<status>\d+)\s+\S+\s+(?P<lines>\d+)l\s+(?P<words>\d+)w\s+(?P<size>\d+)c\s+(?P<url>\S+)"
    r"(?:\s+=>\s+(?P<redirect>\S+))?\s*$"
)

DEFAULT_STATUS_ALLOWLIST = {200, 201, 204, 301, 302, 307, 308, 401, 403}

SCAN_PROGRESS: Dict[int, dict] = {}


def get_progress(scan_id: int) -> Optional[dict]:
    return SCAN_PROGRESS.get(scan_id)


def clear_progress(scan_id: int) -> None:
    SCAN_PROGRESS.pop(scan_id, None)


def _chunked(items: list[str], size: int) -> list[list[str]]:
    if size <= 0:
        size = len(items) or 1
    return [items[i:i + size] for i in range(0, len(items), size)] or [[]]


def _write_chunk_wordlist(words: list[str]) -> str:
    fd, path = tempfile.mkstemp(prefix="reconchain_fuzz_", suffix=".txt")
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(words))
    return path


def _rate_limit_flag(engine: str, enabled: bool, rate: int) -> list[str]:

    if not enabled or not rate or rate <= 0:
        return []
    r = str(int(rate))
    if engine == "ffuf":
        return ["-rate", r]
    if engine == "feroxbuster":
        return ["--rate-limit", r]
    if engine == "dirsearch":
        return ["--max-rate", r]
    return []


async def _via_ffuf(
    base_url: str,
    wordlist_path: str,
    extensions: list[str],
    threads: int = 20,
    recursive: bool = False,
    rate_limit_enabled: bool = False,
    rate_limit: int = 0,
    scan_id: Optional[int] = None,
) -> AsyncIterator[RawResult]:
    safe_threads = max(1, min(threads, 80))
    target_url = f"{base_url.rstrip('/')}/FUZZ"
    cmd = [
        "ffuf", "-u", target_url, "-w", wordlist_path,
        "-mc", ",".join(str(c) for c in sorted(DEFAULT_STATUS_ALLOWLIST)),
        "-noninteractive", "-s", "-json",
        "-t", str(safe_threads),
        "-p", "0.25",
        "-timeout", "5",
        "-ac",
    ]
    if extensions:
        cmd += ["-e", ",".join("." + e.lstrip(".") for e in extensions)]
    if recursive:
        cmd += ["-recursion", "-recursion-strategy", "greedy"]
    cmd += _rate_limit_flag("ffuf", rate_limit_enabled, rate_limit)

    logger.info("dir_fuzz: running ffuf on %s with cmd: %s", base_url, " ".join(cmd))
    async for line in run_cmd_streaming(cmd, timeout=600):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
            url = obj["url"]
            status = int(obj["status"])
            length = int(obj.get("length", 0))
        except (ValueError, KeyError, TypeError):
            continue
        yield RawResult(
            type="directory",
            value=url,
            source="ffuf",
            parent_value=base_url,
            meta={
                "status_code": status,
                "content_length": length,
                "redirect_location": obj.get("redirectlocation") or None,
            },
        )


async def _via_feroxbuster(
    base_url: str,
    wordlist_path: str,
    extensions: list[str],
    threads: int = 20,
    recursive: bool = False,
    rate_limit_enabled: bool = False,
    rate_limit: int = 0,
    scan_id: Optional[int] = None,
) -> AsyncIterator[RawResult]:
    safe_threads = max(1, min(threads, 80))
    status_codes = ",".join(str(c) for c in sorted(DEFAULT_STATUS_ALLOWLIST))
    cmd = [
        "feroxbuster", "-u", base_url, "-w", wordlist_path, "--no-state", "-q",
        "--insecure",
        "-s", status_codes,
        "-t", str(safe_threads),
        "--timeout", "5",
    ]
    if extensions:
        cmd += ["-x", ",".join(e.lstrip(".") for e in extensions)]
    if not recursive:
        cmd += ["--no-recursion"]

  
    cmd += _rate_limit_flag("feroxbuster", rate_limit_enabled, rate_limit)

    logger.info("dir_fuzz: running feroxbuster on %s with cmd: %s", base_url, " ".join(cmd))
    async for line in run_cmd_streaming(cmd, timeout=600):
        line = line.strip()
        if not line:
            continue
        m = FEROX_LINE_RE.match(line)
        if not m:
            continue
        if m.group("url").rstrip("/") == base_url.rstrip("/"):
            continue
        yield RawResult(
            type="directory",
            value=m.group("url"),
            source="feroxbuster",
            parent_value=base_url,
            meta={
                "status_code": int(m.group("status")),
                "content_length": int(m.group("size")),
                "redirect_location": m.group("redirect"),
            },
        )


@functools.lru_cache(maxsize=1)
def _resolve_dirsearch_cmd_prefix() -> Optional[list[str]]:
    path = shutil.which("dirsearch")
    if path:
        try:
            out = subprocess_check(path)
            if out:
                return [path]
        except Exception:
            pass

    try:
        import importlib
        importlib.import_module("dirsearch")
        return [sys.executable, "-m", "dirsearch"]
    except Exception:
        return None


def subprocess_check(path: str) -> bool:
    try:
        out = _subprocess.run([path, "-h"], capture_output=True, text=True, timeout=5)
        combined = (out.stdout + out.stderr).lower()
        return "dirsearch" in combined
    except Exception:
        return False


def dirsearch_available() -> bool:
    return _resolve_dirsearch_cmd_prefix() is not None


def _parse_size_to_bytes(size_str: str) -> int:
    try:
        m = re.match(r"([\d.]+)\s*(B|KB|MB|GB)?", size_str.strip().upper())
        if not m:
            return 0
        val = float(m.group(1))
        mult = {"B": 1, "KB": 1024, "MB": 1024 ** 2, "GB": 1024 ** 3}.get(m.group(2) or "B", 1)
        return int(val * mult)
    except Exception:
        return 0


DIRSEARCH_LINE_RE = re.compile(
    r"^\[\d{2}:\d{2}:\d{2}\]\s+(?P<status>\d{3})\s+-\s+(?P<size>\S+)\s+-\s+(?P<url>\S+)"
    r"(?:\s+->\s+(?P<redirect>\S+))?"
)


async def _via_dirsearch(
    base_url: str,
    wordlist_path: str,
    extensions: list[str],
    threads: int,
    rate_limit_per_sec: int,
    recursive: bool = False,
    rate_limit_enabled: bool = False,
    rate_limit: int = 0,
    scan_id: Optional[int] = None,
) -> AsyncIterator[RawResult]:
    cmd_prefix = _resolve_dirsearch_cmd_prefix()
    if not cmd_prefix:
        raise RuntimeError(
            "dirsearch selected but not found on PATH or importable. "
            "Install it with: pip install dirsearch"
        )

    status_codes = ",".join(str(c) for c in sorted(DEFAULT_STATUS_ALLOWLIST))
    safe_threads = max(1, min(threads, 100))

    cmd = cmd_prefix + [
        "-u", base_url,
        "-w", wordlist_path,
        "-q",
        "--no-color",
        "-t", str(safe_threads),
        "-i", status_codes,
        "--timeout", "5",
    ]
    if extensions:
        cmd += ["-e", ",".join(e.lstrip(".") for e in extensions), "-f"]
    if recursive:
        cmd += ["-r"]
    cmd += _rate_limit_flag("dirsearch", rate_limit_enabled, rate_limit)

    logger.info("dir_fuzz: running dirsearch on %s with cmd: %s", base_url, " ".join(cmd))

    async for line in run_cmd_streaming(cmd, timeout=600):
        line = line.strip()
        if not line:
            continue
        m = DIRSEARCH_LINE_RE.match(line)
        if not m:
            continue
        try:
            status = int(m.group("status"))
        except ValueError:
            continue
        if status not in DEFAULT_STATUS_ALLOWLIST:
            continue

        url = m.group("url")
        if not url.startswith(("http://", "https://")):
            url = f"{base_url.rstrip('/')}/{url.lstrip('/')}"

        yield RawResult(
            type="directory",
            value=url,
            source="dirsearch",
            parent_value=base_url,
            meta={
                "status_code": status,
                "content_length": _parse_size_to_bytes(m.group("size")),
                "redirect_location": m.group("redirect"),
            },
        )


async def _fuzz_target(
    selected: str,
    base_url: str,
    chunks: list[list[str]],
    config: ScanConfig,
    rate: RateLimiter,
    recursive: bool,
    rate_limit_enabled: bool,
    rate_limit: int,
    scan_id: Optional[int],
) -> AsyncIterator[RawResult]:
    for chunk in chunks:
        if not chunk:
            continue
        tmp_path = None
        try:
            if selected == "ffuf":
                tmp_path = _write_chunk_wordlist(chunk)
                async for r in _via_ffuf(
                    base_url, tmp_path, config.fuzz_extensions,
                    config.max_concurrency,
                    recursive=recursive,
                    rate_limit_enabled=rate_limit_enabled,
                    rate_limit=rate_limit,
                    scan_id=scan_id,
                ):
                    yield r
            elif selected == "feroxbuster":
                tmp_path = _write_chunk_wordlist(chunk)
                async for r in _via_feroxbuster(
                    base_url, tmp_path, config.fuzz_extensions,
                    config.max_concurrency,
                    recursive=recursive,
                    rate_limit_enabled=rate_limit_enabled,
                    rate_limit=rate_limit,
                    scan_id=scan_id,
                ):
                    yield r
            elif selected == "dirsearch":
                tmp_path = _write_chunk_wordlist(chunk)
                async for r in _via_dirsearch(
                    base_url, tmp_path, config.fuzz_extensions,
                    config.max_concurrency, config.rate_limit_per_sec,
                    recursive=recursive,
                    rate_limit_enabled=rate_limit_enabled,
                    rate_limit=rate_limit,
                    scan_id=scan_id,
                ):
                    yield r
            else:
                raise RuntimeError(f"unknown fuzz engine: {selected}")
        except Exception as e:
            logger.warning("dir_fuzz: chunk failed for %s: %s (skipping chunk)", base_url, e)
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            if scan_id is not None and scan_id in SCAN_PROGRESS:
                SCAN_PROGRESS[scan_id]["tried"] += len(chunk)


async def run(config: ScanConfig, base_urls: list[str], scan_id: Optional[int] = None) -> AsyncIterator[RawResult]:
    if not base_urls:
        logger.warning("dir_fuzz: no base URLs to fuzz (http_probe likely disabled)")
        return

    words = load_wordlist_words(config.wordlist_id)
    total_words = len(words)
    logger.info("dir_fuzz: using wordlist %s (%d words)", get_wordlist_path(config.wordlist_id), total_words)

    if scan_id is not None:
        SCAN_PROGRESS[scan_id] = {
            "target": base_urls[0] if base_urls else None,
            "tried": 0,
            "total": total_words * len(base_urls),
            "wordlist_total": total_words,
        }

    if total_words == 0:
        if scan_id is not None:
            clear_progress(scan_id)
        return

    engine = getattr(config, "fuzz_engine", FuzzEngine.auto)

    ffuf_verified = which("ffuf", verify_contains="ffuf")
    ferox_verified = which("feroxbuster", verify_contains="feroxbuster")
    dirsearch_verified = dirsearch_available()

    if engine == FuzzEngine.dirsearch:
        if not dirsearch_verified:
            raise RuntimeError(
                "fuzz_engine='dirsearch' was selected but dirsearch isn't installed. "
                "Install it with: pip install dirsearch"
            )
        selected = "dirsearch"
    elif engine == FuzzEngine.ffuf:
        if not ffuf_verified:
            raise RuntimeError("fuzz_engine='ffuf' was selected but ffuf isn't installed/on PATH.")
        selected = "ffuf"
    elif engine == FuzzEngine.feroxbuster:
        if not ferox_verified:
            raise RuntimeError("fuzz_engine='feroxbuster' was selected but feroxbuster isn't installed/on PATH.")
        selected = "feroxbuster"
    else: 
        if dirsearch_verified:
            selected = "dirsearch"
        elif ffuf_verified:
            selected = "ffuf"
        elif ferox_verified:
            selected = "feroxbuster"
        else:
            raise RuntimeError(
                "fuzz_engine='auto' but none of dirsearch, ffuf, or feroxbuster "
                "is installed. Install one of them or pick an engine explicitly."
            )

    logger.info("dir_fuzz: using engine=%s for this scan", selected)

    if selected == "dirsearch":
        chunk_size = max(150, total_words // 10)
    else:
        chunk_size = max(50, total_words // 20)
    chunks = _chunked(words, chunk_size)

    rate = RateLimiter(config.rate_limit_per_sec)

    recursive = bool(getattr(config, "fuzz_recursive", False))
    rate_limit_enabled = bool(getattr(config, "rate_limit_enabled", False))
    rate_limit = int(getattr(config, "rate_limit", 0) or 0)
    logger.info(
        "dir_fuzz: recursive=%s rate_limit_enabled=%s rate_limit=%d",
        recursive, rate_limit_enabled, rate_limit,
    )

    first = True
    for root_url in base_urls:
        if not first:
            await asyncio.sleep(0.5)
        first = False

        logger.info("dir_fuzz: fuzzing %s", root_url)
        if scan_id is not None and scan_id in SCAN_PROGRESS:
            SCAN_PROGRESS[scan_id]["target"] = root_url

        async for r in _fuzz_target(
            selected, root_url, chunks, config, rate,
            recursive=recursive,
            rate_limit_enabled=rate_limit_enabled,
            rate_limit=rate_limit,
            scan_id=scan_id,
        ):
            yield r
