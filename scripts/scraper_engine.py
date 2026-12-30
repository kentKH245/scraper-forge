#!/usr/bin/env python3
"""scraper-forge v3.0 — Zero-dependency stdlib Python 3 web reverse-engineering & scraping CLI.

Runs on Python 3.10+ stdlib only (zero pip install).
Emits compact single-line JSON on stdout by default (--pretty opt-in); progress/errors go to stderr.

Unified Exit Codes (shared by scraper_engine.py and generated extract.py bundles):
  0 - PASS
  1 - DRIFT (schema/parse failure, baseline drift, pagination truncation, lint failure, 0 records)
  2 - BLOCKED (HTTP 401/403/429, WAF/CAPTCHA marker, unexpected login redirect)
  3 - UNREACHABLE (DNS/connection error, timeout, HTTP 5xx after retry)
  4 - CONFIG_ERROR (invalid CLI args, missing bundle/slug, unreadable config, missing binary)
"""

from __future__ import annotations

import argparse
import ast
import base64
import concurrent.futures
import contextlib
import csv
import difflib
import gzip
import hashlib
import html
import http.client
import http.cookiejar
import json
import os
import random
import re
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

try:
    import fcntl
except ImportError:  # Non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

SCHEMA_VERSION = "3.0"
ENGINE_VERSION = "3.0.0"

EXIT_PASS = 0
EXIT_DRIFT = 1
EXIT_BLOCKED = 2
EXIT_UNREACHABLE = 3
EXIT_CONFIG = 4

STATUS_MAP = {
    EXIT_PASS: "PASS",
    EXIT_DRIFT: "DRIFT",
    EXIT_BLOCKED: "BLOCKED",
    EXIT_UNREACHABLE: "UNREACHABLE",
    EXIT_CONFIG: "CONFIG_ERROR",
}

DEFAULT_UA = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)

WAF_MARKERS = (
    "cf-turnstile",
    "just a moment",
    "datadome",
    "perimeterx",
    "akamai",
    "access denied",
    "verify you are human",
    "g-recaptcha",
    "hcaptcha",
    "attention required! | cloudflare",
)

LOGIN_PATH_HINTS = ("/login", "/signin", "/sign-in", "/auth", "/sso")

STATIC_EXTS = {
    ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".avif", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".map",
    ".mp4", ".webm", ".mp3", ".wav", ".pdf",
}

SECRET_HEADER_NAMES = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "x-auth-token", "x-access-token", "x-csrf-token",
    "x-xsrf-token", "x-session-token", "x-amz-security-token",
}

SECRET_KEY_RE = re.compile(
    r"(?:pass(?:word)?|secret|token|api[_-]?key|auth|cookie|session|jwt|bearer|credential|private[_-]?key)",
    re.IGNORECASE,
)

HYGIENE_LEAK_RE = re.compile(
    r"(Cookie:\s*\S+|Authorization:\s*\S+|Bearer\s+[A-Za-z0-9._-]{10,}"
    r"|https?://[^/\s:@]+:[^/\s@]+@"
    r"|(?:api_key|token|secret|password)\s*=\s*['\"][^'\"]{8,}['\"]"
    r"|/working_dir/|/home/[^/\s]+/|/Users/[^/\s]+/|C:\\Users\\"
    r"|<site-slug>|<domain>|<start-url>)",
    re.IGNORECASE,
)

HTML_TAG_RE = re.compile(r"<[a-zA-Z!/][a-zA-Z0-9:-]*(?:\s[^<>]{0,200})?>")
HTML_ENTITY_RE = re.compile(r"&(?:amp|lt|gt|quot|nbsp|apos|#\d+|#x[0-9a-fA-F]+);")

PREFERRED_LIST_KEYS = ("data", "hits", "items", "results", "records", "jobs", "listings", "entries", "rows")
PREFERRED_ID_KEYS = (
    "id", "objectID", "object_id", "uuid", "guid", "story_id", "item_id",
    "code", "symbol", "url", "link", "href", "slug", "key", "sku",
)
METADATA_LIST_KEYS = {"errors", "warnings", "facets", "aggregations", "filters", "breadcrumbs", "headers", "meta"}

JS_ENDPOINT_RE = re.compile(
    r"""['"]((?:https?://[A-Za-z0-9._:-]+)?(?:/graphql(?:/[A-Za-z0-9._/?=&{}:$-]{0,160})?|/(?:api|v[1-4]|search|rest|rpc|data)/[A-Za-z0-9._/?=&{}:$-]{1,160}))['"]""",
    re.IGNORECASE,
)

ALLOWED_BUNDLE_FILES = {
    "SKILL.md", "manifest.json", "extract.py", "schema.json",
    "memory.md", "config.example.json", ".gitignore",
}
REQUIRED_BUNDLE_FILES = {
    "SKILL.md", "manifest.json", "extract.py", "memory.md", "config.example.json", ".gitignore",
}
MANDATORY_CLI_FLAGS = (
    "--out", "--format", "--limit", "--resume", "--delay",
    "--save-cache", "--from-cache", "--self-test",
)

PRETTY_OUTPUT = False


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def emit(
    exit_code: int,
    command: str,
    data: dict[str, Any] | None = None,
    warnings: list[dict[str, str]] | None = None,
    error: str | None = None,
) -> int:
    payload = {
        "schema_version": SCHEMA_VERSION,
        "command": command,
        "status": STATUS_MAP.get(exit_code, "CONFIG_ERROR"),
        "exit_code": exit_code,
        "timestamp": utc_now(),
        "data": data or {},
        "warnings": warnings or [],
        "error": error,
    }
    if PRETTY_OUTPUT:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
    return exit_code


@contextlib.contextmanager
def file_lock(lock_path: Path, non_blocking: bool = False) -> Iterator[None]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = lock_path.open("a+", encoding="utf-8")
    try:
        if fcntl is not None:
            flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if non_blocking else 0)
            fcntl.flock(fh.fileno(), flags)
        yield
    finally:
        if fcntl is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        fh.close()


def atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


def slug_safe(slug: str) -> bool:
    return bool(re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", slug))


def sha256_short(text: str, length: int = 16) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:length]


# ---------------------------------------------------------------------------
# HTTP, Decompression, Charset, WAF, HTML & JS Mining Helpers
# ---------------------------------------------------------------------------

class FetchOutcome:
    def __init__(
        self,
        url: str,
        final_url: str,
        status: int,
        headers: dict[str, str],
        body: str,
        charset: str,
        raw_bytes: int,
        blocked_by: str | None = None,
        unreachable_reason: str | None = None,
    ) -> None:
        self.url = url
        self.final_url = final_url
        self.status = status
        self.headers = headers
        self.body = body
        self.charset = charset
        self.raw_bytes = raw_bytes
        self.blocked_by = blocked_by
        self.unreachable_reason = unreachable_reason


def decompress_bytes(raw: bytes, content_encoding: str) -> bytes:
    enc = (content_encoding or "").lower().strip()
    if "gzip" in enc or (len(raw) >= 2 and raw[:2] == b"\x1f\x8b"):
        try:
            return gzip.decompress(raw)
        except OSError:
            return raw
    if "deflate" in enc:
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                return zlib.decompress(raw, wbits)
            except zlib.error:
                continue
    return raw


def detect_charset(raw: bytes, content_type: str) -> str:
    m = re.search(r"charset=([A-Za-z0-9._-]+)", content_type or "", re.IGNORECASE)
    if m:
        return m.group(1).strip().strip("\"'")
    if raw.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    head = raw[:4096].decode("ascii", errors="ignore")
    m2 = re.search(r'<meta[^>]+charset=["\']?([A-Za-z0-9._-]+)', head, re.IGNORECASE)
    if m2:
        return m2.group(1).strip()
    m3 = re.search(r'encoding=["\']([A-Za-z0-9._-]+)["\']', head[:256], re.IGNORECASE)
    if m3:
        return m3.group(1).strip()
    return "utf-8"


def decode_payload(raw: bytes, content_type: str) -> tuple[str, str]:
    charset = detect_charset(raw, content_type)
    candidates = [charset]
    if charset.lower() in ("gb2312", "gbk"):
        candidates = ["gb18030", "gbk", "utf-8"]
    elif charset.lower() == "big5":
        candidates = ["big5hkscs", "big5", "utf-8"]
    elif charset.lower() != "utf-8":
        candidates.append("utf-8")
    for enc in candidates:
        try:
            return raw.decode(enc), enc
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode(charset, errors="replace"), charset


def classify_block(status: int, body: str, req_url: str, final_url: str) -> str | None:
    if status == 429:
        return "rate_limited"
    if status == 401:
        return "login_wall"
    if status == 403:
        low = body[:8000].lower()
        if any(m in low for m in WAF_MARKERS):
            return "waf_challenge"
        return "forbidden"
    low = body[:8000].lower()
    if any(m in low for m in WAF_MARKERS):
        return "waf_challenge"
    req_path = urllib.parse.urlsplit(req_url).path.lower()
    fin_path = urllib.parse.urlsplit(final_url).path.lower()
    if fin_path != req_path and any(h in fin_path for h in LOGIN_PATH_HINTS) and not any(h in req_path for h in LOGIN_PATH_HINTS):
        return "login_wall"
    return None


def encoding_corruption_ratio(text: str) -> float:
    if not text:
        return 0.0
    return text.count("\ufffd") / max(1, len(text))


def build_opener(cookie_jar: http.cookiejar.CookieJar | None = None) -> urllib.request.OpenerDirector:
    handlers: list[Any] = []
    if cookie_jar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(cookie_jar))
    return urllib.request.build_opener(*handlers)


def fetch_http(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str | bytes | None = None,
    timeout: int = 20,
    cookie_jar: http.cookiejar.CookieJar | None = None,
    save_cache: Path | None = None,
    from_cache: Path | None = None,
    retries: int = 1,
    max_bytes: int = 0,
) -> FetchOutcome:
    cache_key = sha256_short(f"{method.upper()}:{url}:{body or ''}", 24)
    if from_cache is not None:
        cpath = from_cache / f"{cache_key}.json"
        if not cpath.is_file():
            legacy = from_cache / f"{sha256_short(url, 24)}.txt"
            if legacy.is_file():
                txt = legacy.read_text(encoding="utf-8", errors="replace")
                blk = classify_block(200, txt, url, url)
                return FetchOutcome(url, url, 200, {}, txt, "utf-8", len(txt.encode()), blocked_by=blk)
            return FetchOutcome(url, url, 0, {}, "", "utf-8", 0, unreachable_reason=f"Cache miss for {url}")
        cached = json.loads(cpath.read_text(encoding="utf-8"))
        blk = classify_block(cached["status"], cached["body"], url, cached.get("final_url", url))
        return FetchOutcome(
            url=url,
            final_url=cached.get("final_url", url),
            status=cached["status"],
            headers=cached.get("headers", {}),
            body=cached["body"],
            charset=cached.get("charset", "utf-8"),
            raw_bytes=cached.get("raw_bytes", len(cached["body"])),
            blocked_by=blk,
        )

    req_headers: dict[str, str] = {
        "User-Agent": os.environ.get("SCRAPER_UA", DEFAULT_UA),
        "Accept-Encoding": "gzip, deflate",
    }
    if headers:
        req_headers.update(headers)
    data_bytes: bytes | None = None
    if body is not None:
        data_bytes = body.encode("utf-8") if isinstance(body, str) else body
        if not any(k.lower() == "content-type" for k in req_headers):
            stripped = data_bytes.lstrip()
            req_headers["Content-Type"] = "application/json" if stripped.startswith((b"{", b"[")) else "application/x-www-form-urlencoded"

    opener = build_opener(cookie_jar)
    last_err = ""
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data_bytes, headers=req_headers, method=method.upper())
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(max_bytes) if max_bytes > 0 else resp.read()
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                decompressed = decompress_bytes(raw, resp_headers.get("content-encoding", ""))
                text, charset = decode_payload(decompressed, resp_headers.get("content-type", ""))
                final_url = resp.geturl() or url
                blk = classify_block(resp.status, text, url, final_url)
                if save_cache is not None:
                    save_cache.mkdir(parents=True, exist_ok=True)
                    atomic_write_json(
                        save_cache / f"{cache_key}.json",
                        {
                            "url": url,
                            "final_url": final_url,
                            "status": resp.status,
                            "headers": resp_headers,
                            "charset": charset,
                            "raw_bytes": len(raw),
                            "body": text,
                        },
                    )
                return FetchOutcome(url, final_url, resp.status, resp_headers, text, charset, len(raw), blocked_by=blk)
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                return FetchOutcome(url, url, 304, {}, "", "utf-8", 0)
            raw = exc.read() if exc.fp else b""
            resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            decompressed = decompress_bytes(raw, resp_headers.get("content-encoding", ""))
            text, charset = decode_payload(decompressed, resp_headers.get("content-type", ""))
            final_url = exc.geturl() or url
            blk = classify_block(exc.code, text, url, final_url)
            if blk is not None:
                return FetchOutcome(url, final_url, exc.code, resp_headers, text, charset, len(raw), blocked_by=blk)
            if exc.code >= 500:
                last_err = f"HTTP {exc.code}"
                if attempt < retries:
                    time.sleep(0.5)
                    continue
                return FetchOutcome(url, final_url, exc.code, resp_headers, text, charset, len(raw), unreachable_reason=last_err)
            return FetchOutcome(url, final_url, exc.code, resp_headers, text, charset, len(raw))
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            last_err = str(exc)
            if attempt < retries:
                time.sleep(0.5)
                continue
            return FetchOutcome(url, url, 0, {}, "", "utf-8", 0, unreachable_reason=last_err)
    return FetchOutcome(url, url, 0, {}, "", "utf-8", 0, unreachable_reason=last_err or "unknown error")


def prune_html(raw: str, max_chars: int = 8000) -> str:
    cleaned = re.sub(r"<!--[\s\S]*?-->", "", raw)
    cleaned = re.sub(
        r"<(script|style|svg|noscript|nav|header|footer)\b[^>]*>[\s\S]*?</\1>",
        "",
        cleaned,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"\s{2,}", " ", cleaned)
    return cleaned[:max_chars] if max_chars > 0 else cleaned


def extract_hydration_json(raw: str) -> dict[str, Any]:
    found: dict[str, Any] = {}
    m = re.search(
        r'<script[^>]+id=["\']__NEXT_DATA__["\'][^>]*>([\s\S]*?)</script>',
        raw,
        re.IGNORECASE,
    )
    if m:
        try:
            found["__NEXT_DATA__"] = json.loads(m.group(1).strip())
        except json.JSONDecodeError:
            pass
    for var_name in ("__INITIAL_STATE__", "__NUXT__", "__DATA__"):
        m2 = re.search(rf"window\.{var_name}\s*=\s*(\{{[\s\S]*?\}})\s*;", raw)
        if m2:
            try:
                found[var_name] = json.loads(m2.group(1))
            except json.JSONDecodeError:
                pass
    ld_blocks = re.findall(
        r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>([\s\S]*?)</script>',
        raw,
        re.IGNORECASE,
    )
    parsed_ld: list[Any] = []
    for blk in ld_blocks[:5]:
        try:
            parsed_ld.append(json.loads(blk.strip()))
        except json.JSONDecodeError:
            continue
    if parsed_ld:
        found["application/ld+json"] = parsed_ld if len(parsed_ld) > 1 else parsed_ld[0]
    return found


def mine_js_endpoints(base_url: str, html_body: str, timeout: int = 10, max_scripts: int = 5, offline: bool = False) -> list[dict[str, str]]:
    """Fetch same-origin <script src> chunks and regex-mine hidden API/GraphQL endpoints."""
    base_parts = urllib.parse.urlsplit(base_url)
    base_origin = f"{base_parts.scheme}://{base_parts.netloc}"
    script_srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html_body, re.IGNORECASE)
    found: list[dict[str, str]] = []
    seen_ep: set[str] = set()

    # Also scan inline scripts
    for m in JS_ENDPOINT_RE.finditer(html_body):
        ep = m.group(1)
        full_ep = urllib.parse.urljoin(base_origin, ep)
        if full_ep not in seen_ep:
            seen_ep.add(full_ep)
            found.append({"endpoint": full_ep, "source": "inline"})

    if offline:
        return found

    fetched = 0
    for src in script_srcs:
        if fetched >= max_scripts:
            break
        full_src = urllib.parse.urljoin(base_url, src)
        sp = urllib.parse.urlsplit(full_src)
        if f"{sp.scheme}://{sp.netloc}" != base_origin:
            continue
        fetched += 1
        out = fetch_http(full_src, timeout=min(timeout, 10), retries=0, max_bytes=524288)
        if out.status != 200 or not out.body:
            continue
        for m in JS_ENDPOINT_RE.finditer(out.body):
            ep = m.group(1)
            full_ep = urllib.parse.urljoin(base_origin, ep)
            if full_ep not in seen_ep:
                seen_ep.add(full_ep)
                found.append({"endpoint": full_ep, "source": sp.path})
                if len(found) >= 30:
                    return found
    return found


def infer_data_list(obj: Any, prefix: str = "") -> tuple[str, list[dict[str, Any]]]:
    if isinstance(obj, list):
        dicts = [x for x in obj if isinstance(x, dict)]
        if dicts:
            return prefix, dicts
        return "", []
    if not isinstance(obj, dict):
        return "", []

    candidates: list[tuple[int, int, str, list[dict[str, Any]]]] = []

    def walk(node: Any, path: str, depth: int) -> None:
        if depth > 5:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                if k.lower() in METADATA_LIST_KEYS:
                    continue
                sub = f"{path}.{k}" if path else k
                if isinstance(v, list):
                    dicts = [x for x in v if isinstance(x, dict)]
                    if dicts:
                        prio = 2 if k.lower() in PREFERRED_LIST_KEYS else 1
                        candidates.append((prio, len(dicts), sub, dicts))
                elif isinstance(v, dict):
                    walk(v, sub, depth + 1)
        elif isinstance(node, list) and depth == 0:
            dicts = [x for x in node if isinstance(x, dict)]
            if dicts:
                candidates.append((1, len(dicts), path, dicts))

    walk(obj, prefix, 0)
    if not candidates:
        return "", []
    candidates.sort(key=lambda t: (t[0], t[1]), reverse=True)
    return candidates[0][2], candidates[0][3]


def infer_dedup_key(records: list[dict[str, Any]]) -> tuple[str | None, float]:
    if not records:
        return None, 0.0
    n = len(records)
    all_keys: list[str] = list(PREFERRED_ID_KEYS)
    for k in records[0].keys():
        if k not in all_keys:
            all_keys.append(k)
    best_key: str | None = None
    best_ratio = 0.0
    for key in all_keys:
        vals: list[str] = []
        valid = True
        for rec in records:
            v = rec.get(key)
            if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip():
                vals.append(str(v).strip())
            else:
                valid = False
                break
        if not valid or len(vals) < n:
            continue
        ratio = len(set(vals)) / n
        if ratio >= 0.98 and key in PREFERRED_ID_KEYS:
            return key, round(ratio, 4)
        if ratio > best_ratio:
            best_key = key
            best_ratio = ratio
    return (best_key, round(best_ratio, 4)) if best_ratio >= 0.98 else (None, round(best_ratio, 4))


def detect_html_in_values(records: list[dict[str, Any]]) -> dict[str, int]:
    hits: dict[str, int] = {}
    for rec in records:
        for k, v in rec.items():
            if isinstance(v, str) and (HTML_TAG_RE.search(v) or HTML_ENTITY_RE.search(v)):
                hits[k] = hits.get(k, 0) + 1
    return hits


def is_error_only_payload(obj: Any) -> bool:
    if not isinstance(obj, dict) or not obj:
        return False
    err_keys = {"error", "errors", "err", "message", "detail", "status_code", "code"}
    return set(k.lower() for k in obj.keys()).issubset(err_keys) and any(
        k.lower() in {"error", "errors", "err"} for k in obj.keys()
    )


def get_by_path(obj: Any, dotted_path: str, default: Any = "") -> Any:
    if not dotted_path:
        return obj
    cur = obj
    for part in dotted_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return default
    return default if cur is None else cur


# ---------------------------------------------------------------------------
# Subcommand 1: probe (with --mine-js)
# ---------------------------------------------------------------------------

def parse_robots(base_url: str, timeout: int, from_cache: Path | None) -> dict[str, Any]:
    parts = urllib.parse.urlsplit(base_url)
    robots_url = f"{parts.scheme}://{parts.netloc}/robots.txt"
    if from_cache is not None:
        return {"status": "skipped_cache", "crawl_delay": None, "sitemaps": [], "disallowed_match": False}
    out = fetch_http(robots_url, timeout=min(timeout, 10), retries=0)
    if out.status != 200 or not out.body:
        return {"status": "none", "crawl_delay": None, "sitemaps": [], "disallowed_match": False}
    sitemaps: list[str] = []
    crawl_delay: float | None = None
    disallowed: list[str] = []
    in_star = False
    for line in out.body.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        k, v = [x.strip() for x in line.split(":", 1)]
        kl = k.lower()
        if kl == "sitemap" and v:
            sitemaps.append(v)
        elif kl == "user-agent":
            in_star = v == "*"
        elif in_star and kl == "crawl-delay":
            try:
                crawl_delay = float(v)
            except ValueError:
                pass
        elif in_star and kl == "disallow" and v:
            disallowed.append(v)
    req_path = parts.path or "/"
    disallowed_match = any(req_path.startswith(d) for d in disallowed if d != "")
    return {
        "status": "read",
        "crawl_delay": crawl_delay,
        "sitemaps": sitemaps[:10],
        "disallowed_match": disallowed_match,
    }


def parse_rss_items(xml_text: str) -> list[dict[str, Any]]:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    items: list[dict[str, Any]] = []
    for item in root.findall(".//item")[:20]:
        rec = {
            "id": (item.findtext("guid") or item.findtext("link") or "").strip(),
            "title": (item.findtext("title") or "").strip(),
            "url": (item.findtext("link") or "").strip(),
            "published": (item.findtext("pubDate") or "").strip(),
        }
        if rec["id"] or rec["title"]:
            items.append(rec)
    if not items:
        ns = {"atom": "http://www.w3.org/2005/Atom"}
        for entry in root.findall(".//atom:entry", ns)[:20]:
            link_el = entry.find("atom:link", ns)
            href = link_el.attrib.get("href", "") if link_el is not None else ""
            rec = {
                "id": (entry.findtext("atom:id", "", ns) or href).strip(),
                "title": (entry.findtext("atom:title", "", ns) or "").strip(),
                "url": href.strip(),
                "published": (entry.findtext("atom:updated", "", ns) or "").strip(),
            }
            if rec["id"] or rec["title"]:
                items.append(rec)
    return items




def parse_sitemap(sitemap_urls: list[str], timeout: int, from_cache: Path | None, max_urls: int = 100) -> list[str]:
    """Parse sitemap.xml / sitemapindex (1 level deep, gzip-aware) using stdlib ElementTree."""
    found: list[str] = []
    seen: set[str] = set()
    queue = list(sitemap_urls[:3])
    visited_maps: set[str] = set()
    while queue and len(found) < max_urls:
        sm_url = queue.pop(0)
        if sm_url in visited_maps:
            continue
        visited_maps.add(sm_url)
        out = fetch_http(sm_url, timeout=min(timeout, 10), from_cache=from_cache, retries=0)
        if out.status != 200 or not out.body:
            continue
        try:
            root = ET.fromstring(out.body)
        except ET.ParseError:
            continue
        tag_l = root.tag.lower()
        if tag_l.endswith("sitemapindex"):
            for loc in root.findall(".//{*}loc"):
                u = (loc.text or "").strip()
                if u and u not in visited_maps and len(queue) < 5:
                    queue.append(u)
        else:
            for loc in root.findall(".//{*}loc"):
                u = (loc.text or "").strip()
                if u and u not in seen:
                    seen.add(u)
                    found.append(u)
                    if len(found) >= max_urls:
                        break
    return found


def cmd_probe(args: argparse.Namespace, workdir: Path) -> int:
    save_cache = Path(args.save_cache) if args.save_cache else None
    from_cache = Path(args.from_cache) if args.from_cache else None
    headers: dict[str, str] = {}
    for h in args.header or []:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    if args.ua:
        headers["User-Agent"] = args.ua

    from_file = Path(args.from_file) if getattr(args, "from_file", "") else None
    headless_used = bool(getattr(args, "headless", False))
    if from_file is not None:
        if not from_file.is_file():
            return emit(EXIT_CONFIG, "probe", error=f"Snapshot file not found: {from_file}")
        raw = decompress_bytes(from_file.read_bytes(), "")
        suf = from_file.suffix.lower()
        ctype_hint = "application/json" if suf == ".json" else ("application/xml" if suf in (".xml", ".rss", ".atom") else "text/html")
        body_txt, charset = decode_payload(raw, ctype_hint)
        robots = {"status": "offline_skipped", "disallowed": [], "sitemaps": []}
        out = FetchOutcome(
            url=args.url,
            final_url=args.url,
            status=200,
            headers={"content-type": ctype_hint},
            body=body_txt,
            charset=charset,
            raw_bytes=len(raw),
            blocked_by=classify_block(200, body_txt, args.url, args.url),
        )
    elif headless_used:
        rres = cdp_render_page(
            args.url,
            chrome_bin=getattr(args, "chrome_bin", ""),
            cdp_ws_url=getattr(args, "cdp_ws_url", ""),
            wait_sec=float(getattr(args, "wait_sec", 5.0)),
            wait_selector=getattr(args, "wait_selector", ""),
            click_selector=getattr(args, "click_selector", ""),
            scroll_rounds=int(getattr(args, "scroll_rounds", 0)),
            headers=headers or None,
            user_agent=args.ua,
            timeout=float(args.timeout),
        )
        if not rres.get("ok"):
            return emit(rres.get("exit_code", EXIT_UNREACHABLE), "probe", error=rres.get("error", "Headless render failed"))
        robots = {"status": "headless_skipped", "disallowed": [], "sitemaps": []}
        final_u = rres["final_url"] or args.url
        body_txt = rres["html"]
        out = FetchOutcome(
            url=args.url,
            final_url=final_u,
            status=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=body_txt,
            charset="utf-8",
            raw_bytes=len(body_txt.encode("utf-8")),
            blocked_by=classify_block(200, body_txt, args.url, final_u),
        )
    else:
        robots = parse_robots(args.url, args.timeout, from_cache)
        jar = http.cookiejar.CookieJar()
        out = fetch_http(
            args.url,
            method=args.method,
            headers=headers,
            body=args.body,
            timeout=args.timeout,
            cookie_jar=jar,
            save_cache=save_cache,
            from_cache=from_cache,
        )

    warnings: list[dict[str, str]] = []
    if out.unreachable_reason:
        return emit(
            EXIT_UNREACHABLE,
            "probe",
            data={"url": args.url, "http_status": out.status, "robots": robots},
            error=out.unreachable_reason,
        )
    if out.blocked_by:
        return emit(
            EXIT_BLOCKED,
            "probe",
            data={
                "url": args.url,
                "final_url": out.final_url,
                "http_status": out.status,
                "recommended_tier": "tier3-blocked",
                "blocked_by": out.blocked_by,
                "robots": robots,
            },
            error=f"Blocked ({out.blocked_by}) with HTTP {out.status}",
        )

    corrupt = encoding_corruption_ratio(out.body)
    if corrupt > 0.01:
        warnings.append({
            "code": "encoding_corruption",
            "message": f"Decoded text contains {corrupt:.1%} U+FFFD replacement chars (charset={out.charset})",
        })

    ctype = out.headers.get("content-type", "").lower()
    inferred: dict[str, Any] = {}
    hydration_keys: list[str] = []
    feeds: list[str] = []
    mined_js: list[dict[str, str]] = []
    empty_spa = False
    rec_tier = "tier1-html"
    pruned_preview = ""

    stripped = out.body.lstrip()
    parsed_json: Any = None
    if "json" in ctype or stripped.startswith(("{", "[")):
        try:
            parsed_json = json.loads(out.body)
        except json.JSONDecodeError:
            parsed_json = None

    if parsed_json is not None:
        if is_error_only_payload(parsed_json):
            warnings.append({"code": "error_only_payload", "message": "HTTP 200 returned an error-only JSON object"})
        rec_tier = "tier1-json"
        items_path, records = infer_data_list(parsed_json)
        dk, uniq = infer_dedup_key(records)
        inferred = {
            "source_type": "json",
            "items_path": items_path,
            "item_count": len(records),
            "dedup_key": dk,
            "dedup_uniqueness": uniq,
            "fields": list(records[0].keys())[:30] if records else [],
            "sample_record": records[0] if records else None,
        }
    elif "xml" in ctype or stripped.startswith(("<?xml", "<rss", "<feed")):
        rss_items = parse_rss_items(out.body)
        if rss_items:
            rec_tier = "tier1-rss"
            dk, uniq = infer_dedup_key(rss_items)
            inferred = {
                "source_type": "rss",
                "items_path": "",
                "item_count": len(rss_items),
                "dedup_key": dk,
                "dedup_uniqueness": uniq,
                "fields": list(rss_items[0].keys()),
                "sample_record": rss_items[0],
            }
    else:
        feeds = re.findall(
            r'<link[^>]+type=["\']application/(?:rss|atom)\+xml["\'][^>]+href=["\']([^"\']+)["\']',
            out.body,
            re.IGNORECASE,
        )[:5]
        hydration = extract_hydration_json(out.body)
        hydration_keys = list(hydration.keys())
        if hydration:
            for hkey, hobj in hydration.items():
                ipath, recs = infer_data_list(hobj)
                if recs:
                    rec_tier = "tier1-hydration"
                    dk, uniq = infer_dedup_key(recs)
                    inferred = {
                        "source_type": "hydration",
                        "hydration_key": hkey,
                        "items_path": ipath,
                        "item_count": len(recs),
                        "dedup_key": dk,
                        "dedup_uniqueness": uniq,
                        "fields": list(recs[0].keys())[:30],
                        "sample_record": recs[0],
                    }
                    break
        if args.mine_js:
            mined_js = mine_js_endpoints(out.final_url, out.body, timeout=args.timeout, offline=(from_file is not None or bool(getattr(args, "cdp_ws_url", ""))))
        pruned_preview = prune_html(out.body, max_chars=args.max_html_chars)
        visible_text = re.sub(r"<[^>]+>", " ", pruned_preview).strip()
        if not inferred and len(visible_text) < 200 and re.search(r'id=["\'](?:root|app|__next)["\']', out.body, re.I):
            empty_spa = True
            rec_tier = "tier2-browser"

    sitemap_urls: list[str] = []
    if getattr(args, "sitemap", False) and from_file is None:
        sm_candidates = list(robots.get("sitemaps") or [])
        if not sm_candidates:
            parts = urllib.parse.urlsplit(out.final_url)
            sm_candidates = [f"{parts.scheme}://{parts.netloc}/sitemap.xml"]
        sitemap_urls = parse_sitemap(sm_candidates, args.timeout, from_cache)

    suggested_cmd = ""
    if inferred:
        dom = urllib.parse.urlsplit(out.final_url).netloc
        slug_guess = re.sub(r"[^a-z0-9]+", "-", dom.lower()).strip("-") or "site"
        st = inferred.get("source_type", "json")
        dk_g = inferred.get("dedup_key") or "id"
        ip_g = inferred.get("items_path") or ""
        hk_g = inferred.get("hydration_key") or ""
        suggested_cmd = (
            f"python3 scripts/scraper_engine.py scaffold {slug_guess} --site {dom} "
            f"--url {args.url} --source-type {st} --dedup-key {dk_g}"
            + (f" --items-path {ip_g}" if ip_g else "")
            + (f" --hydration-key {hk_g}" if hk_g else "")
        )

    return emit(
        EXIT_PASS,
        "probe",
        data={
            "url": args.url,
            "final_url": out.final_url,
            "offline_from_file": str(from_file) if from_file is not None else "",
            "headless_rendered": headless_used,
            "http_status": out.status,
            "charset": out.charset,
            "recommended_tier": rec_tier,
            "robots": robots,
            "feeds": feeds,
            "sitemap_urls": sitemap_urls,
            "mined_js_endpoints": mined_js,
            "suggested_scaffold_cmd": suggested_cmd,
            "signals": {
                "content_type": ctype,
                "hydration_keys": hydration_keys,
                "empty_spa_shell": empty_spa,
                "waf_markers": [],
            },
            "inferred": inferred,
            "pruned_html_preview": pruned_preview[:2000] if pruned_preview else "",
            "cache_dir": str(save_cache) if save_cache else None,
        },
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# Subcommand 2: ingest-har (Structural Reducer + Pre-LLM Secret Redaction)
# ---------------------------------------------------------------------------

def _collect_secret_values(entries: list[dict[str, Any]]) -> set[str]:
    secrets: set[str] = set()
    for ent in entries:
        req = ent.get("request", {})
        for h in req.get("headers", []):
            name = str(h.get("name", "")).lower()
            val = str(h.get("value", "")).strip()
            if (name in SECRET_HEADER_NAMES or SECRET_KEY_RE.search(name)) and len(val) >= 6:
                secrets.add(val)
                for part in re.split(r"[;\s=,&]+", val):
                    if len(part) >= 8:
                        secrets.add(part)
        for ck in req.get("cookies", []):
            val = str(ck.get("value", "")).strip()
            if len(val) >= 6:
                secrets.add(val)
        for qs in req.get("queryString", []):
            name = str(qs.get("name", ""))
            val = str(qs.get("value", "")).strip()
            if SECRET_KEY_RE.search(name) and len(val) >= 6:
                secrets.add(val)
    return secrets


def _scrub_text(text: str, secrets: set[str]) -> tuple[str, int]:
    count = 0
    out = text
    for s in sorted(secrets, key=len, reverse=True):
        if s and s in out:
            out = out.replace(s, "<REDACTED>")
            count += 1
    return out, count


def _value_type_name(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "bool"
    if isinstance(val, int):
        return "int"
    if isinstance(val, float):
        return "float"
    if isinstance(val, str):
        return "str"
    if isinstance(val, list):
        return "list"
    if isinstance(val, dict):
        return "dict"
    return type(val).__name__


def _schema_from_records(records: list[dict[str, Any]], secrets: set[str]) -> dict[str, str]:
    types: dict[str, set[str]] = {}
    for rec in records[:20]:
        for k, v in rec.items():
            clean_k, _ = _scrub_text(str(k), secrets)
            types.setdefault(clean_k, set()).add(_value_type_name(v))
    return {k: "|".join(sorted(vs)) for k, vs in list(types.items())[:40]}


def _normalize_route(url: str, secrets: set[str]) -> tuple[str, dict[str, list[str]]]:
    parts = urllib.parse.urlsplit(url)
    segs = []
    for seg in parts.path.split("/"):
        if re.fullmatch(r"\d+", seg):
            segs.append("{int}")
        elif re.fullmatch(r"[0-9a-fA-F-]{16,}", seg):
            segs.append("{id}")
        else:
            clean_seg, _ = _scrub_text(seg, secrets)
            segs.append(clean_seg)
    norm_path = "/".join(segs)
    qs_pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    param_vals: dict[str, list[str]] = {}
    q_template_parts = []
    for k, v in qs_pairs:
        if SECRET_KEY_RE.search(k):
            q_template_parts.append(f"{k}=<REDACTED>")
            continue
        param_vals.setdefault(k, []).append(v)
        vtype = "{int}" if re.fullmatch(r"-?\d+", v) else "{str}"
        q_template_parts.append(f"{k}={vtype}")
    origin = f"{parts.scheme}://{parts.netloc}"
    tmpl = f"{origin}{norm_path}" + (f"?{'&'.join(q_template_parts)}" if q_template_parts else "")
    return tmpl, param_vals


def cmd_ingest_har(args: argparse.Namespace, workdir: Path) -> int:
    har_path = Path(args.har_path)
    if not har_path.is_file():
        return emit(EXIT_CONFIG, "ingest-har", error=f"HAR file not found: {har_path}")
    try:
        har = json.loads(har_path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        return emit(EXIT_CONFIG, "ingest-har", error=f"Invalid HAR JSON: {exc}")

    entries = har.get("log", {}).get("entries", [])
    if not isinstance(entries, list):
        return emit(EXIT_CONFIG, "ingest-har", error="HAR missing log.entries list")

    allowed = {o.strip().rstrip("/").lower() for o in (args.allowed_origins or "").split(",") if o.strip()}
    secrets = _collect_secret_values(entries)

    dropped = {"static_assets": 0, "other_origins": 0, "websockets": 0}
    excluded_origins: set[str] = set()
    kept_entries: list[dict[str, Any]] = []

    for ent in entries:
        req = ent.get("request", {})
        url = str(req.get("url", ""))
        parts = urllib.parse.urlsplit(url)
        if parts.scheme in ("ws", "wss"):
            dropped["websockets"] += 1
            continue
        origin = f"{parts.scheme}://{parts.netloc}".lower()
        if allowed and origin not in allowed:
            dropped["other_origins"] += 1
            excluded_origins.add(origin)
            continue
        ext = Path(parts.path).suffix.lower()
        resp = ent.get("response", {})
        mime = str(resp.get("content", {}).get("mimeType", "")).lower()
        if ext in STATIC_EXTS or mime.startswith(("image/", "font/", "audio/", "video/", "text/css")):
            dropped["static_assets"] += 1
            continue
        kept_entries.append(ent)

    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    redacted_count = len(secrets)

    for ent in kept_entries:
        req = ent.get("request", {})
        resp = ent.get("response", {})
        method = str(req.get("method", "GET")).upper()
        url = str(req.get("url", ""))
        route_tmpl, qvals = _normalize_route(url, secrets)
        gkey = (method, route_tmpl)
        grp = grouped.setdefault(
            gkey,
            {
                "method": method,
                "route_template": route_tmpl,
                "call_count": 0,
                "status_codes": set(),
                "required_headers": set(),
                "auth_headers_detected": set(),
                "cookie_names_detected": set(),
                "query_values": {},
                "request_body_keys": set(),
                "response_schema": {},
                "replayable_tier1": True,
            },
        )
        grp["call_count"] += 1
        grp["status_codes"].add(int(resp.get("status", 0) or 0))
        for k, vs in qvals.items():
            grp["query_values"].setdefault(k, []).extend(vs)
        for h in req.get("headers", []):
            hname = str(h.get("name", ""))
            hlow = hname.lower()
            if hlow in SECRET_HEADER_NAMES or SECRET_KEY_RE.search(hlow):
                grp["auth_headers_detected"].add(hname)
            elif hlow in ("accept", "content-type", "x-requested-with", "origin", "referer"):
                grp["required_headers"].add(hname)
        for ck in req.get("cookies", []):
            cname = str(ck.get("name", ""))
            if cname:
                clean_c, c_red = _scrub_text(cname, secrets)
                redacted_count += c_red
                grp["cookie_names_detected"].add(clean_c)

        post_text = str(req.get("postData", {}).get("text", "") or "")
        if post_text:
            try:
                pobj = json.loads(post_text)
                if isinstance(pobj, dict):
                    for pk in pobj.keys():
                        clean_pk, _ = _scrub_text(str(pk), secrets)
                        grp["request_body_keys"].add(clean_pk)
            except json.JSONDecodeError:
                pass

        body_text = str(resp.get("content", {}).get("text", "") or "")
        if body_text and not grp["response_schema"]:
            try:
                robj = json.loads(body_text)
                ipath, recs = infer_data_list(robj)
                if recs:
                    grp["response_schema"] = {
                        "items_path": ipath,
                        "fields": _schema_from_records(recs, secrets),
                    }
            except json.JSONDecodeError:
                pass

    endpoints: list[dict[str, Any]] = []
    for grp in sorted(grouped.values(), key=lambda g: g["call_count"], reverse=True)[: args.max_endpoints]:
        pag: dict[str, Any] = {"type": "none", "param": None, "values_seen": []}
        for pname, pvals in grp["query_values"].items():
            pl = pname.lower()
            uniq_vals = list(dict.fromkeys(pvals))[:10]
            if pl in ("page", "p", "pageno", "page_num") and len(uniq_vals) >= 1:
                pag = {"type": "page", "param": pname, "values_seen": uniq_vals}
                break
            if pl in ("offset", "start", "skip"):
                pag = {"type": "offset", "param": pname, "values_seen": uniq_vals}
                break
            if pl in ("cursor", "after", "next_token", "page_token"):
                pag = {"type": "cursor", "param": pname, "values_seen": ["<REDACTED_OR_OPAQUE>" for _ in uniq_vals[:3]]}
                break
        endpoints.append({
            "method": grp["method"],
            "route_template": grp["route_template"],
            "call_count": grp["call_count"],
            "status_codes": sorted(grp["status_codes"]),
            "required_headers": sorted(grp["required_headers"]),
            "auth_headers_detected": sorted(grp["auth_headers_detected"]),
            "cookie_names_detected": sorted(grp["cookie_names_detected"]),
            "request_body_keys": sorted(grp["request_body_keys"]),
            "pagination": pag,
            "response_schema": grp["response_schema"],
            "replayable_tier1": bool(grp["replayable_tier1"] and 200 in grp["status_codes"]),
        })

    result_data = {
        "har_entries_total": len(entries),
        "har_entries_kept": len(kept_entries),
        "dropped_counts": dropped,
        "excluded_origins": sorted(excluded_origins)[:20],
        "redacted_secrets_count": redacted_count,
        "endpoints": endpoints,
    }
    if args.out:
        atomic_write_json(Path(args.out), result_data)
    return emit(EXIT_PASS, "ingest-har", data=result_data)


# ---------------------------------------------------------------------------
# Subcommand 3: replay (Live POST/CookieJar Verification + Header Minimization)
# ---------------------------------------------------------------------------

def _load_cdp_cookies_into_jar(cookies_path: Path, jar: http.cookiejar.CookieJar) -> list[str]:
    """Load CDP Network.getAllCookies JSON (from render --cookies-out) into a stdlib CookieJar."""
    raw = json.loads(cookies_path.read_text(encoding="utf-8"))
    items = raw.get("cookies", []) if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
    loaded: list[str] = []
    for ck in items:
        if not isinstance(ck, dict) or not ck.get("name"):
            continue
        domain = str(ck.get("domain") or "localhost")
        path = str(ck.get("path") or "/")
        c = http.cookiejar.Cookie(
            version=0,
            name=str(ck["name"]),
            value=str(ck.get("value", "")),
            port=None,
            port_specified=False,
            domain=domain,
            domain_specified=bool(domain),
            domain_initial_dot=domain.startswith("."),
            path=path,
            path_specified=True,
            secure=bool(ck.get("secure", False)),
            expires=int(ck["expires"]) if isinstance(ck.get("expires"), (int, float)) and ck["expires"] > 0 else None,
            discard=False,
            comment=None,
            comment_url=None,
            rest={},
            rfc2109=False,
        )
        jar.set_cookie(c)
        loaded.append(c.name)
    return sorted(set(loaded))


def cmd_replay(args: argparse.Namespace, workdir: Path) -> int:
    headers: dict[str, str] = {}
    for h in args.header or []:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()

    jar = http.cookiejar.CookieJar()
    seeded_cookies: list[str] = []
    if getattr(args, "cookies_file", ""):
        ck_p = Path(args.cookies_file)
        if not ck_p.is_file():
            return emit(EXIT_CONFIG, "replay", error=f"Cookies file not found: {ck_p}")
        try:
            seeded_cookies = _load_cdp_cookies_into_jar(ck_p, jar)
        except (OSError, json.JSONDecodeError) as exc:
            return emit(EXIT_CONFIG, "replay", error=f"Invalid cookies file: {exc}")
    if args.seed_url:
        seed_out = fetch_http(args.seed_url, method="GET", timeout=args.timeout, cookie_jar=jar)
        if seed_out.unreachable_reason:
            return emit(EXIT_UNREACHABLE, "replay", error=f"Seed URL unreachable: {seed_out.unreachable_reason}")
        if seed_out.blocked_by:
            return emit(EXIT_BLOCKED, "replay", data={"blocked_by": seed_out.blocked_by}, error="Seed URL blocked")
        seeded_cookies = sorted(set(seeded_cookies) | {c.name for c in jar})

    baseline = fetch_http(
        args.url,
        method=args.method,
        headers=headers,
        body=args.body,
        timeout=args.timeout,
        cookie_jar=jar,
        retries=0,
    )
    if baseline.unreachable_reason:
        return emit(EXIT_UNREACHABLE, "replay", error=baseline.unreachable_reason)
    if baseline.blocked_by:
        return emit(
            EXIT_BLOCKED,
            "replay",
            data={"http_status": baseline.status, "blocked_by": baseline.blocked_by, "replayable_tier1": False},
            error=f"Replay blocked ({baseline.blocked_by})",
        )
    if baseline.status >= 400:
        return emit(
            EXIT_DRIFT,
            "replay",
            data={"http_status": baseline.status, "replayable_tier1": False},
            error=f"Replay returned HTTP {baseline.status}",
        )

    minimal_headers = dict(headers)
    dropped_headers: list[str] = []
    if args.minimize_headers and headers:
        for hkey in list(headers.keys()):
            trial = {k: v for k, v in minimal_headers.items() if k != hkey}
            t_out = fetch_http(
                args.url,
                method=args.method,
                headers=trial,
                body=args.body,
                timeout=args.timeout,
                cookie_jar=jar,
                retries=0,
            )
            if t_out.status == baseline.status and not t_out.blocked_by and not t_out.unreachable_reason:
                if bool(t_out.body.strip()) == bool(baseline.body.strip()):
                    minimal_headers = trial
                    dropped_headers.append(hkey)

    inferred_count = 0
    try:
        parsed = json.loads(baseline.body)
        _, recs = infer_data_list(parsed)
        inferred_count = len(recs)
    except json.JSONDecodeError:
        pass

    return emit(
        EXIT_PASS,
        "replay",
        data={
            "url": args.url,
            "method": args.method.upper(),
            "http_status": baseline.status,
            "charset": baseline.charset,
            "replayable_tier1": True,
            "seeded_cookie_names": seeded_cookies,
            "minimal_header_names": sorted(minimal_headers.keys()),
            "dropped_header_names": sorted(dropped_headers),
            "inferred_item_count": inferred_count,
            "response_bytes": baseline.raw_bytes,
        },
    )


# ---------------------------------------------------------------------------
# Subcommand 4: capture (Stdlib CDP WebSocket + getResponseBody + Scroll/Wait)
# ---------------------------------------------------------------------------

def _ws_build_client_frame(payload: bytes, opcode: int = 0x1) -> bytes:
    mask_key = os.urandom(4)
    length = len(payload)
    header = bytearray([0x80 | opcode])
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask_key)
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return bytes(header) + masked


def _ws_read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("WebSocket closed")
        buf.extend(chunk)
    return bytes(buf)


def _ws_read_frame_raw(sock: socket.socket) -> tuple[bool, int, bytes]:
    hdr = _ws_read_exact(sock, 2)
    fin = bool(hdr[0] & 0x80)
    opcode = hdr[0] & 0x0F
    masked = bool(hdr[1] & 0x80)
    length = hdr[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", _ws_read_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _ws_read_exact(sock, 8))[0]
    mask_key = _ws_read_exact(sock, 4) if masked else b""
    payload = _ws_read_exact(sock, length)
    if masked:
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return fin, opcode, payload


def _ws_read_frame(sock: socket.socket) -> tuple[int, bytes]:
    _, op, payload = _ws_read_frame_raw(sock)
    return op, payload


def _ws_read_message(sock: socket.socket) -> tuple[int, bytes]:
    """Read a complete RFC 6455 message, reassembling fragmented frames and replying Pong to Ping."""
    chunks: list[bytes] = []
    msg_op = 0
    while True:
        fin, op, payload = _ws_read_frame_raw(sock)
        if op == 0x9:  # Ping -> send Pong
            sock.sendall(_ws_build_client_frame(payload, opcode=0xA))
            continue
        if op == 0xA:  # Pong -> ignore
            continue
        if op == 0x8:  # Close
            return 0x8, payload
        if op != 0x0:
            msg_op = op
        chunks.append(payload)
        if fin:
            return msg_op, b"".join(chunks)


def _decode_cdp_body_result(result_obj: dict[str, Any], max_chars: int = 524288) -> str:
    """Decode CDP Network.getResponseBody result (handling base64Encoded flag)."""
    body = str(result_obj.get("body", "") or "")
    if result_obj.get("base64Encoded"):
        try:
            body = base64.b64decode(body).decode("utf-8", errors="replace")
        except Exception:
            return ""
    return body[:max_chars]


def _cdp_connect(ws_url: str, timeout: float = 10.0) -> socket.socket:
    parsed = urllib.parse.urlsplit(ws_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 80
    path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    sock = socket.create_connection((host, port), timeout=timeout)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    handshake = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    )
    sock.sendall(handshake.encode("ascii"))
    resp = bytearray()
    while not resp.endswith(b"\r\n\r\n"):
        if len(resp) >= 8192:
            raise ConnectionError("CDP WebSocket handshake header too large")
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("CDP WebSocket handshake failed")
        resp.extend(ch)
    if b" 101 " not in bytes(resp).split(b"\r\n", 1)[0]:
        raise ConnectionError(f"CDP WebSocket rejected: {bytes(resp[:120])!r}")
    return sock


def _find_chrome_binary() -> str | None:
    env_bin = os.environ.get("SCRAPER_CHROME_BIN", "").strip()
    if env_bin:
        if Path(env_bin).is_file():
            return env_bin
        resolved = shutil.which(env_bin)
        if resolved:
            return resolved
    for cand in (
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
        "microsoft-edge",
        "microsoft-edge-stable",
        "brave-browser",
    ):
        path = shutil.which(cand)
        if path:
            return path
    # macOS standard .app bundles
    mac_candidates = (
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    )
    for mp in mac_candidates:
        if Path(mp).is_file():
            return mp
    # Windows standard install paths
    win_roots = [
        os.environ.get("PROGRAMFILES", ""),
        os.environ.get("PROGRAMFILES(X86)", ""),
        os.environ.get("LOCALAPPDATA", ""),
    ]
    win_rel = (
        Path("Google") / "Chrome" / "Application" / "chrome.exe",
        Path("Microsoft") / "Edge" / "Application" / "msedge.exe",
        Path("Chromium") / "Application" / "chrome.exe",
        Path("BraveSoftware") / "Brave-Browser" / "Application" / "brave.exe",
    )
    for root in win_roots:
        if not root:
            continue
        for rel in win_rel:
            cand_p = Path(root) / rel
            if cand_p.is_file():
                return str(cand_p)
    return None


def cdp_render_page(
    url: str,
    *,
    chrome_bin: str = "",
    cdp_ws_url: str = "",
    wait_sec: float = 5.0,
    wait_selector: str = "",
    click_selector: str = "",
    scroll_rounds: int = 0,
    headers: dict[str, str] | None = None,
    user_agent: str = "",
    timeout: float = 25.0,
    capture_har: bool = False,
    capture_cookies: bool = False,
) -> dict[str, Any]:
    """Zero-pip pure-stdlib CDP headless browser controller.

    Spawns an ephemeral system Chrome/Chromium/Edge process with --headless=new
    (or attaches to an existing --cdp-ws-url), executes optional click/scroll/wait
    primitives, and returns rendered outerHTML, final URL, optional HAR entries,
    and optional browser cookies with guaranteed process/profile cleanup.
    """
    proc: subprocess.Popen[Any] | None = None
    tmp_profile: Path | None = None
    ws_url = cdp_ws_url.strip()

    if not ws_url:
        chrome = chrome_bin or _find_chrome_binary()
        if not chrome:
            return {
                "ok": False,
                "exit_code": EXIT_CONFIG,
                "error": (
                    "No Chrome/Chromium/Edge binary found (checked SCRAPER_CHROME_BIN, PATH, "
                    "macOS .app, and Windows Program Files). Install Chromium/Chrome, pass "
                    "--cdp-ws-url, or use --from-file / ingest-har instead."
                ),
            }
        tmp_profile = Path(tempfile.mkdtemp(prefix="sf_cdp_"))
        port_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        port_sock.bind(("127.0.0.1", 0))
        cdp_port = port_sock.getsockname()[1]
        port_sock.close()
        proc = subprocess.Popen(
            [
                chrome,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--disable-blink-features=AutomationControlled",
                f"--remote-debugging-port={cdp_port}",
                f"--user-data-dir={tmp_profile}",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    sock: socket.socket | None = None
    entries_by_rid: dict[str, dict[str, Any]] = {}
    bodies_captured = 0
    cookies: list[dict[str, Any]] = []
    rendered_html = ""
    final_url = url
    selector_matched = False
    clicked = False
    scrolls_done = 0

    try:
        if not ws_url:
            for _ in range(30):
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", cdp_port, timeout=2)
                    conn.request("GET", "/json")
                    r = conn.getresponse()
                    targets = json.loads(r.read().decode("utf-8"))
                    conn.close()
                    for t in targets:
                        if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                            ws_url = t["webSocketDebuggerUrl"]
                            break
                    if ws_url:
                        break
                except OSError:
                    time.sleep(0.25)
            if not ws_url:
                return {
                    "ok": False,
                    "exit_code": EXIT_UNREACHABLE,
                    "error": "Headless browser CDP endpoint did not start in time",
                }

        sock = _cdp_connect(ws_url, timeout=float(timeout))
        sock.settimeout(0.4)
        msg_id = 0
        pending_body_ids: dict[int, str] = {}
        pending_rpc: dict[int, dict[str, Any]] = {}
        req_map: dict[str, dict[str, Any]] = {}
        sel_check_ids: set[int] = set()
        click_check_ids: set[int] = set()

        def send_cdp(method: str, params: dict[str, Any] | None = None) -> int:
            nonlocal msg_id
            msg_id += 1
            payload = json.dumps({"id": msg_id, "method": method, "params": params or {}}).encode("utf-8")
            sock.sendall(_ws_build_client_frame(payload))
            return msg_id

        def process_event(evt: dict[str, Any]) -> None:
            nonlocal bodies_captured, selector_matched, clicked
            if "id" in evt:
                eid = evt["id"]
                if eid in sel_check_ids:
                    sel_check_ids.discard(eid)
                    val = (evt.get("result") or {}).get("result", {}).get("value")
                    if val is True:
                        selector_matched = True
                    return
                if eid in click_check_ids:
                    click_check_ids.discard(eid)
                    val = (evt.get("result") or {}).get("result", {}).get("value")
                    if val is True:
                        clicked = True
                    return
                if eid in pending_body_ids:
                    rid = pending_body_ids.pop(eid)
                    res_obj = evt.get("result", {})
                    if rid in entries_by_rid and isinstance(res_obj, dict) and "body" in res_obj:
                        entries_by_rid[rid]["response"]["content"]["text"] = _decode_cdp_body_result(res_obj)
                        bodies_captured += 1
                    return
                pending_rpc[eid] = evt
                return

            if not capture_har:
                return
            m = evt.get("method")
            p = evt.get("params", {})
            if m == "Network.requestWillBeSent":
                rid = p.get("requestId", "")
                req_obj = p.get("request", {})
                req_map[rid] = {
                    "url": req_obj.get("url", ""),
                    "method": req_obj.get("method", "GET"),
                    "headers": [{"name": k, "value": str(v)} for k, v in (req_obj.get("headers") or {}).items()],
                    "postData": {"text": req_obj.get("postData", "")},
                }
            elif m == "Network.responseReceived":
                rid = p.get("requestId", "")
                resp_obj = p.get("response", {})
                if rid in req_map:
                    entries_by_rid[rid] = {
                        "request": req_map[rid],
                        "response": {
                            "status": int(resp_obj.get("status", 0) or 0),
                            "content": {"mimeType": resp_obj.get("mimeType", ""), "text": ""},
                        },
                    }
            elif m == "Network.loadingFinished":
                rid = p.get("requestId", "")
                ent = entries_by_rid.get(rid)
                if ent:
                    mime = str(ent["response"]["content"].get("mimeType", "")).lower()
                    url_ext = Path(urllib.parse.urlsplit(ent["request"]["url"]).path).suffix.lower()
                    if url_ext not in STATIC_EXTS and ("json" in mime or ("javascript" not in mime and "css" not in mime and "image" not in mime)):
                        cid = send_cdp("Network.getResponseBody", {"requestId": rid})
                        pending_body_ids[cid] = rid

        def call_cdp_sync(method: str, params: dict[str, Any] | None = None, wait_timeout: float = 4.0) -> dict[str, Any]:
            cid = send_cdp(method, params)
            end_t = time.monotonic() + wait_timeout
            while time.monotonic() < end_t:
                if cid in pending_rpc:
                    return pending_rpc.pop(cid)
                try:
                    opcode, frame = _ws_read_message(sock)
                except socket.timeout:
                    continue
                except EOFError:
                    break
                if opcode == 0x8:
                    break
                if opcode != 0x1:
                    continue
                try:
                    evt = json.loads(frame.decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    continue
                process_event(evt)
                if cid in pending_rpc:
                    return pending_rpc.pop(cid)
            return {}

        send_cdp("Network.enable")
        send_cdp("Page.enable")
        send_cdp("Runtime.enable")
        if headers:
            send_cdp("Network.setExtraHTTPHeaders", {"headers": headers})
        if user_agent:
            send_cdp("Network.setUserAgentOverride", {"userAgent": user_agent})
        send_cdp("Page.navigate", {"url": url})

        scrolls_left = max(0, int(scroll_rounds))
        fast_cadence = float(wait_sec) <= 2.0
        step_gap = 0.25 if fast_cadence else 1.1
        now_start = time.monotonic()
        next_sel_at = now_start + (0.1 if fast_cadence else 0.6)
        next_scroll_at = now_start + (0.2 if fast_cadence else 1.5)
        click_sent = False
        click_ready_at = now_start + (0.15 if fast_cadence else 0.8)
        deadline = now_start + float(wait_sec) + (scrolls_left * step_gap)

        while time.monotonic() < deadline:
            now_m = time.monotonic()
            if wait_selector and not selector_matched and now_m >= next_sel_at:
                sel_js = json.dumps(wait_selector)
                sid = send_cdp("Runtime.evaluate", {"expression": f"Boolean(document.querySelector({sel_js}))", "returnByValue": True})
                sel_check_ids.add(sid)
                next_sel_at = now_m + (0.2 if fast_cadence else 0.7)

            can_interact = (not wait_selector) or selector_matched
            if click_selector and not click_sent and can_interact and now_m >= click_ready_at:
                csel_js = json.dumps(click_selector)
                cid = send_cdp(
                    "Runtime.evaluate",
                    {
                        "expression": f"(() => {{ const el = document.querySelector({csel_js}); if (el) {{ el.click(); return true; }} return false; }})()",
                        "returnByValue": True,
                    },
                )
                click_check_ids.add(cid)
                click_sent = True

            if scrolls_left > 0 and can_interact and now_m >= next_scroll_at:
                send_cdp("Runtime.evaluate", {"expression": "window.scrollTo(0, document.body.scrollHeight);"})
                scrolls_left -= 1
                scrolls_done += 1
                next_scroll_at = now_m + step_gap

            try:
                opcode, frame = _ws_read_message(sock)
            except socket.timeout:
                if (wait_selector and selector_matched) and (not click_selector or (click_sent and not click_check_ids)) and scrolls_left == 0 and not pending_body_ids:
                    break
                continue
            except EOFError:
                break
            if opcode == 0x8:
                break
            if opcode != 0x1:
                continue
            try:
                evt = json.loads(frame.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                continue
            process_event(evt)
            if (wait_selector and selector_matched) and (not click_selector or (click_sent and not click_check_ids)) and scrolls_left == 0:
                deadline = min(deadline, time.monotonic() + (0.25 if fast_cadence else 0.8))

        if capture_har and pending_body_ids:
            drain_deadline = time.monotonic() + 1.5
            while pending_body_ids and time.monotonic() < drain_deadline:
                try:
                    opcode, frame = _ws_read_message(sock)
                except (socket.timeout, EOFError):
                    break
                if opcode != 0x1:
                    continue
                try:
                    evt = json.loads(frame.decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    continue
                process_event(evt)

        dom_evt = call_cdp_sync(
            "Runtime.evaluate",
            {"expression": "document.documentElement ? document.documentElement.outerHTML : ''", "returnByValue": True},
        )
        rendered_html = str((dom_evt.get("result") or {}).get("result", {}).get("value") or "")

        url_evt = call_cdp_sync(
            "Runtime.evaluate",
            {"expression": "window.location.href", "returnByValue": True},
        )
        eval_url = str((url_evt.get("result") or {}).get("result", {}).get("value") or "").strip()
        if eval_url and eval_url != "about:blank":
            final_url = eval_url

        if capture_cookies:
            ck_evt = call_cdp_sync("Network.getAllCookies")
            raw_cks = (ck_evt.get("result") or {}).get("cookies")
            if isinstance(raw_cks, list):
                cookies = raw_cks
    except (OSError, ConnectionError) as exc:
        return {"ok": False, "exit_code": EXIT_UNREACHABLE, "error": f"CDP render failed: {exc}"}
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        if tmp_profile is not None:
            shutil.rmtree(tmp_profile, ignore_errors=True)

    return {
        "ok": True,
        "url": url,
        "final_url": final_url,
        "html": rendered_html,
        "entries": list(entries_by_rid.values()),
        "bodies_captured": bodies_captured,
        "cookies": cookies,
        "selector_matched": selector_matched,
        "clicked": clicked,
        "scrolls_done": scrolls_done,
    }


def cmd_render(args: argparse.Namespace, workdir: Path) -> int:
    headers: dict[str, str] = {}
    for h in args.header or []:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    res = cdp_render_page(
        args.url,
        chrome_bin=args.chrome_bin,
        cdp_ws_url=args.cdp_ws_url,
        wait_sec=args.wait_sec,
        wait_selector=args.wait_selector,
        click_selector=args.click_selector,
        scroll_rounds=args.scroll_rounds,
        headers=headers or None,
        user_agent=args.ua,
        timeout=args.timeout,
        capture_har=bool(args.har_out),
        capture_cookies=bool(args.cookies_out),
    )
    if not res.get("ok"):
        return emit(res.get("exit_code", EXIT_UNREACHABLE), "render", error=res.get("error", "Render failed"))

    out_path = Path(args.out) if args.out else (workdir / ".cache" / "rendered.html")
    atomic_write_text(out_path, res["html"])

    har_out_str = ""
    if args.har_out:
        har_p = Path(args.har_out)
        har_obj = {
            "log": {
                "version": "1.2",
                "creator": {"name": "scraper-forge", "version": ENGINE_VERSION},
                "entries": res["entries"],
            }
        }
        atomic_write_json(har_p, har_obj)
        har_out_str = str(har_p)

    cookies_out_str = ""
    if args.cookies_out:
        ck_p = Path(args.cookies_out)
        atomic_write_json(ck_p, {"url": res["final_url"], "cookies": res["cookies"]})
        cookies_out_str = str(ck_p)

    return emit(
        EXIT_PASS,
        "render",
        data={
            "url": args.url,
            "final_url": res["final_url"],
            "out": str(out_path),
            "html_bytes": len(res["html"].encode("utf-8")),
            "selector_matched": res["selector_matched"],
            "clicked": res["clicked"],
            "scrolls_done": res["scrolls_done"],
            "har_out": har_out_str,
            "entries_captured": len(res["entries"]),
            "bodies_captured": res["bodies_captured"],
            "cookies_out": cookies_out_str,
            "cookies_count": len(res["cookies"]),
        },
    )


def cmd_capture(args: argparse.Namespace, workdir: Path) -> int:
    res = cdp_render_page(
        args.url,
        chrome_bin=args.chrome_bin,
        cdp_ws_url=getattr(args, "cdp_ws_url", ""),
        wait_sec=args.wait_sec,
        wait_selector=args.wait_selector,
        click_selector=getattr(args, "click_selector", ""),
        scroll_rounds=args.scroll_rounds,
        timeout=args.timeout,
        capture_har=True,
        capture_cookies=bool(getattr(args, "cookies_out", "")),
    )
    if not res.get("ok"):
        return emit(res.get("exit_code", EXIT_UNREACHABLE), "capture", error=res.get("error", "Capture failed"))

    entries = res["entries"]
    har_obj = {"log": {"version": "1.2", "creator": {"name": "scraper-forge", "version": ENGINE_VERSION}, "entries": entries}}
    out_path = Path(args.out) if args.out else (workdir / ".cache" / "capture.har")
    atomic_write_json(out_path, har_obj)

    cookies_out_str = ""
    if getattr(args, "cookies_out", ""):
        ck_p = Path(args.cookies_out)
        atomic_write_json(ck_p, {"url": res["final_url"], "cookies": res["cookies"]})
        cookies_out_str = str(ck_p)

    return emit(
        EXIT_PASS,
        "capture",
        data={
            "url": args.url,
            "final_url": res["final_url"],
            "entries_captured": len(entries),
            "bodies_captured": res["bodies_captured"],
            "har_path": str(out_path),
            "cookies_out": cookies_out_str,
            "cookies_count": len(res["cookies"]),
        },
    )


# ---------------------------------------------------------------------------
# Subcommand 5: scaffold (Declarative v2.1 Standalone Bundle Compiler)
# ---------------------------------------------------------------------------

def _render_extract_py(
    slug: str,
    start_url: str,
    dedup_key: str,
    required_fields: list[str],
    source_type: str,
    items_path: str,
    default_delay: float,
) -> str:
    req_tuple = ", ".join(repr(f) for f in required_fields)
    if len(required_fields) == 1:
        req_tuple += ","
    return f'''#!/usr/bin/env python3
"""Standalone declarative extractor for {slug} (scraper-forge v3.0, Python 3 stdlib only)."""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import csv
import gzip
import hashlib
import html as html_lib
import html.parser
import http.cookiejar
import json
import os
import random
import re
import socket
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]

SITE_SLUG = {slug!r}
START_URL = {start_url!r}
SOURCE_TYPE = {source_type!r}
DEFAULT_ITEMS_PATH = {items_path!r}
DEDUP_KEY = {dedup_key!r}
REQUIRED_FIELDS = ({req_tuple})
WAF_MARKERS = (
    "cf-turnstile",
    "just a moment",
    "datadome",
    "perimeterx",
    "akamai",
    "access denied",
    "verify you are human",
    "g-recaptcha",
    "hcaptcha",
)
LOGIN_HINTS = ("/login", "/signin", "/sign-in", "/auth", "/sso")
DEFAULT_UA = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)

_LAST_REQ_TS = 0.0
_REQUEST_DELAY = 0.0
_SAVE_CACHE_DIR: Path | None = None
_FROM_CACHE_DIR: Path | None = None
_FROM_FILE_PATH: Path | None = None
_ETAG_PATH: Path | None = None
_COOKIE_JAR = http.cookiejar.CookieJar()


@contextlib.contextmanager
def run_lock(lock_path: Path) -> Iterator[None]:
    """Prevent overlapping scheduled/cron runs from corrupting outputs."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = lock_path.open("a+", encoding="utf-8")
    try:
        if fcntl is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print(f"[CONFIG_ERROR] Another run is active (lock held: {{lock_path}})", file=sys.stderr)
                sys.exit(4)
        yield
    finally:
        if fcntl is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        fh.close()


def _decompress(raw: bytes, encoding: str) -> bytes:
    enc = (encoding or "").lower()
    if "gzip" in enc or (len(raw) >= 2 and raw[:2] == b"\\x1f\\x8b"):
        try:
            return gzip.decompress(raw)
        except OSError:
            return raw
    if "deflate" in enc:
        for wb in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                return zlib.decompress(raw, wb)
            except zlib.error:
                continue
    return raw


def _decode(raw: bytes, content_type: str) -> str:
    m = re.search(r"charset=([A-Za-z0-9._-]+)", content_type or "", re.IGNORECASE)
    charset = m.group(1).strip().strip("\\"'") if m else "utf-8"
    if not m:
        head = raw[:4096].decode("ascii", errors="ignore")
        m2 = re.search(r'<meta[^>]+charset=["\\']?([A-Za-z0-9._-]+)', head, re.IGNORECASE)
        if m2:
            charset = m2.group(1).strip()
    cands = [charset]
    if charset.lower() in ("gb2312", "gbk"):
        cands = ["gb18030", "gbk", "utf-8"]
    elif charset.lower() == "big5":
        cands = ["big5hkscs", "big5", "utf-8"]
    elif charset.lower() != "utf-8":
        cands.append("utf-8")
    for enc in cands:
        try:
            return raw.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode(charset, errors="replace")


def classify_http(status: int, body: str, req_url: str = "", final_url: str = "") -> None:
    low = body[:8000].lower()
    if status in (401, 403, 429) or any(m in low for m in WAF_MARKERS):
        print(f"[BLOCKED] HTTP {{status}} or WAF marker detected", file=sys.stderr)
        sys.exit(2)
    if req_url and final_url:
        rp = urllib.parse.urlsplit(req_url).path.lower()
        fp = urllib.parse.urlsplit(final_url).path.lower()
        if fp != rp and any(h in fp for h in LOGIN_HINTS) and not any(h in rp for h in LOGIN_HINTS):
            print(f"[BLOCKED] Redirected to login wall: {{final_url}}", file=sys.stderr)
            sys.exit(2)


def prune_html(raw: str, max_chars: int = 0) -> str:
    cleaned = re.sub(r"<!--[\\s\\S]*?-->", "", raw)
    cleaned = re.sub(
        r"<(script|style|svg|noscript|nav|header|footer)\\b[^>]*>[\\s\\S]*?</\\1>",
        "",
        cleaned,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"\\s{{2,}}", " ", cleaned)
    return cleaned[:max_chars] if max_chars > 0 else cleaned


def load_schema(schema_path: Path | None = None) -> dict[str, Any]:
    path = schema_path or (Path(__file__).resolve().parent / "schema.json")
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {{}}


def get_by_path(obj: Any, dotted_path: str, default: Any = "") -> Any:
    if not dotted_path:
        return obj
    cur = obj
    for part in dotted_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return default
    return default if cur is None else cur


def _cache_file(cache_dir: Path, url: str, method: str = "GET", body: str = "") -> Path:
    digest = hashlib.sha256(f"{{method}}:{{url}}:{{body}}".encode("utf-8")).hexdigest()[:24]
    return cache_dir / f"{{digest}}.txt"


def _pace_request() -> None:
    global _LAST_REQ_TS
    if _REQUEST_DELAY > 0 and _LAST_REQ_TS > 0:
        target = _REQUEST_DELAY + random.uniform(0.2, 0.8)
        elapsed = time.monotonic() - _LAST_REQ_TS
        if elapsed < target:
            time.sleep(target - elapsed)
    _LAST_REQ_TS = time.monotonic()


def _load_etags() -> dict[str, dict[str, str]]:
    if _ETAG_PATH and _ETAG_PATH.is_file():
        try:
            return json.loads(_ETAG_PATH.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {{}}
    return {{}}


def _save_etags(data: dict[str, dict[str, str]]) -> None:
    if _ETAG_PATH:
        _ETAG_PATH.parent.mkdir(parents=True, exist_ok=True)
        _ETAG_PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")


class NotModifiedError(Exception):
    pass


def fetch_text(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str | bytes | None = None,
    timeout: int = 20,
) -> str:
    body_str = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else (body or "")
    if _FROM_FILE_PATH is not None:
        if not _FROM_FILE_PATH.is_file():
            print(f"[CONFIG_ERROR] Snapshot file not found: {{_FROM_FILE_PATH}}", file=sys.stderr)
            sys.exit(4)
        raw = _decompress(_FROM_FILE_PATH.read_bytes(), "")
        text = _decode(raw, "")
        classify_http(200, text, url, url)
        return text
    if _FROM_CACHE_DIR is not None:
        cpath = _cache_file(_FROM_CACHE_DIR, url, method, body_str)
        if not cpath.is_file():
            print(f"[DRIFT] Cache miss for {{url}} in {{_FROM_CACHE_DIR}}", file=sys.stderr)
            sys.exit(1)
        text = cpath.read_text(encoding="utf-8", errors="replace")
        classify_http(200, text, url, url)
        return text

    req_headers = {{
        "User-Agent": os.environ.get("SCRAPER_UA", DEFAULT_UA),
        "Accept-Encoding": "gzip, deflate",
    }}
    if headers:
        req_headers.update(headers)
    etags = _load_etags() if (_ETAG_PATH and method.upper() == "GET") else {{}}
    if url in etags:
        if etags[url].get("etag"):
            req_headers["If-None-Match"] = etags[url]["etag"]
        if etags[url].get("last_modified"):
            req_headers["If-Modified-Since"] = etags[url]["last_modified"]

    data_bytes = body.encode("utf-8") if isinstance(body, str) else body
    if data_bytes is not None and not any(k.lower() == "content-type" for k in req_headers):
        req_headers["Content-Type"] = "application/json" if data_bytes.lstrip().startswith((b"{{", b"[")) else "application/x-www-form-urlencoded"

    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(_COOKIE_JAR))
    for attempt in range(2):
        _pace_request()
        req = urllib.request.Request(url, data=data_bytes, headers=req_headers, method=method.upper())
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read()
                text = _decode(_decompress(raw, resp.headers.get("Content-Encoding", "")), resp.headers.get("Content-Type", ""))
                classify_http(resp.status, text, url, resp.geturl() or url)
                if _ETAG_PATH and method.upper() == "GET":
                    et = resp.headers.get("ETag")
                    lm = resp.headers.get("Last-Modified")
                    if et or lm:
                        etags[url] = {{k: v for k, v in (("etag", et), ("last_modified", lm)) if v}}
                        _save_etags(etags)
                if _SAVE_CACHE_DIR is not None:
                    _SAVE_CACHE_DIR.mkdir(parents=True, exist_ok=True)
                    _cache_file(_SAVE_CACHE_DIR, url, method, body_str).write_text(text, encoding="utf-8")
                return text
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                raise NotModifiedError(url)
            if exc.code == 429 and attempt == 0:
                ra = (exc.headers.get("Retry-After", "") if exc.headers else "").strip()
                try:
                    wait_s = float(ra)
                except ValueError:
                    wait_s = -1.0
                if 0.0 <= wait_s <= 30.0:
                    time.sleep(wait_s)
                    continue
            raw = exc.read() if exc.fp else b""
            text = _decode(_decompress(raw, exc.headers.get("Content-Encoding", "") if exc.headers else ""), exc.headers.get("Content-Type", "") if exc.headers else "")
            classify_http(exc.code, text, url, exc.geturl() or url)
            if exc.code >= 500:
                if attempt == 0:
                    time.sleep(1.0)
                    continue
                print(f"[UNREACHABLE] HTTP {{exc.code}} on {{url}}", file=sys.stderr)
                sys.exit(3)
            print(f"[DRIFT] HTTP {{exc.code}} on {{url}}", file=sys.stderr)
            sys.exit(1)
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            if attempt == 0:
                time.sleep(1.0)
                continue
            print(f"[UNREACHABLE] Network error on {{url}}: {{exc}}", file=sys.stderr)
            sys.exit(3)
    sys.exit(3)


def _apply_fallbacks(rec: dict[str, Any], schema: dict[str, Any]) -> dict[str, Any]:
    fallbacks: dict[str, str] = schema.get("field_fallbacks", {{}})
    for fname, tmpl in fallbacks.items():
        if rec.get(fname) in (None, ""):
            try:
                rec[fname] = tmpl.format(**rec)
            except KeyError:
                pass
    url_base = schema.get("url_base") or START_URL
    if url_base and isinstance(rec.get("url"), str) and rec["url"] and not rec["url"].startswith(("http://", "https://")):
        rec["url"] = urllib.parse.urljoin(url_base, rec["url"])
    return rec


def _expand_env_headers(raw_headers: dict[str, str] | None) -> dict[str, str]:
    if not raw_headers:
        return {{}}
    out: dict[str, str] = {{}}
    for k, v in raw_headers.items():
        val = str(v)
        for m in list(re.finditer(r"\$\{{([A-Za-z_][A-Za-z0-9_]*)\}}", val)):
            env_name = m.group(1)
            env_val = os.environ.get(env_name)
            if env_val is None:
                print(f"[CONFIG_ERROR] Missing required env var '{{env_name}}' for header '{{k}}'", file=sys.stderr)
                sys.exit(4)
            val = val.replace(m.group(0), env_val)
        out[str(k)] = val
    return out


def _apply_one_transform(val: Any, op: str) -> Any:
    if op.startswith("default:"):
        return op[8:] if (val is None or str(val).strip() == "") else val
    if val is None:
        return None
    if op == "strip_html":
        return html_lib.unescape(re.sub(r"<[^>]+>", "", str(val))).strip()
    if op == "trim":
        return str(val).strip()
    if op == "lower":
        return str(val).lower()
    if op == "upper":
        return str(val).upper()
    if op == "to_float":
        cleaned = re.sub(r"[^0-9.-]", "", str(val))
        return float(cleaned) if cleaned not in ("", "-", ".") else None
    if op == "to_int":
        cleaned = re.sub(r"[^0-9-]", "", str(val))
        return int(cleaned) if cleaned not in ("", "-") else None
    if op.startswith("prefix:"):
        pref = op[7:]
        s = str(val)
        return s if s.startswith(pref) else (pref + s)
    if op.startswith("regex:"):
        pat = op[6:]
        m = re.search(pat, str(val))
        if not m:
            return ""
        return m.group(1) if m.lastindex else m.group(0)
    return val


def _apply_transforms(rec: dict[str, Any], transforms: dict[str, Any] | None) -> dict[str, Any]:
    if not transforms:
        return rec
    for fname, ops in transforms.items():
        if fname not in rec:
            continue
        op_list = [ops] if isinstance(ops, str) else list(ops)
        val = rec[fname]
        for op in op_list:
            val = _apply_one_transform(val, str(op))
        rec[fname] = val
    return rec


def _enrich_detail_records(records: list[dict[str, Any]], detail_cfg: dict[str, Any], req_headers: dict[str, str]) -> list[dict[str, Any]]:
    """2-stage list -> detail page fan-out using stdlib ThreadPoolExecutor."""
    url_field = str(detail_cfg.get("url_field", "url"))
    d_stype = str(detail_cfg.get("source_type", "json")).lower()
    d_fields: dict[str, str] = detail_cfg.get("fields", {{}})
    d_transforms: dict[str, Any] = detail_cfg.get("transforms", {{}})
    d_hyd_key = str(detail_cfg.get("hydration_key", "__NEXT_DATA__"))
    d_html_pats: dict[str, str] = detail_cfg.get("html_field_regexes", {{}})
    workers = max(1, min(8, int(detail_cfg.get("workers", 4))))

    def fetch_one(rec: dict[str, Any]) -> dict[str, Any]:
        durl = str(rec.get(url_field) or "").strip()
        if not durl:
            return rec
        raw = fetch_text(durl, headers=req_headers)
        extra: dict[str, Any] = {{}}
        if d_stype == "html":
            cleaned = prune_html(raw)
            for fname, fpat in d_html_pats.items():
                m = re.search(fpat, cleaned, re.IGNORECASE | re.DOTALL)
                val = m.group(1) if (m and m.lastindex) else (m.group(0) if m else "")
                extra[fname] = html_lib.unescape(re.sub(r"<[^>]+>", "", val)).strip()
        else:
            obj = _parse_hydration_payload(raw, d_hyd_key) if d_stype == "hydration" else json.loads(raw)
            for fname, path in d_fields.items():
                extra[fname] = get_by_path(obj, path)
        _apply_transforms(extra, d_transforms)
        rec.update(extra)
        return rec

    if workers == 1 or len(records) <= 1:
        return [fetch_one(r) for r in records]
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(fetch_one, records))


def _parse_rss_records(xml_text: str, field_map: dict[str, str]) -> list[dict[str, Any]]:
    root = ET.fromstring(xml_text)
    out: list[dict[str, Any]] = []
    for item in root.findall(".//item"):
        raw = {{
            "id": (item.findtext("guid") or item.findtext("link") or "").strip(),
            "title": (item.findtext("title") or "").strip(),
            "url": (item.findtext("link") or "").strip(),
            "published": (item.findtext("pubDate") or "").strip(),
            "description": (item.findtext("description") or "").strip(),
        }}
        rec = {{k: raw.get(v, (item.findtext(v) or "").strip()) for k, v in field_map.items()}} if field_map else raw
        if rec.get(DEDUP_KEY) or rec.get("title"):
            out.append(rec)
    if not out:
        ns = {{"atom": "http://www.w3.org/2005/Atom"}}
        for entry in root.findall(".//atom:entry", ns):
            link_el = entry.find("atom:link", ns)
            href = link_el.attrib.get("href", "") if link_el is not None else ""
            raw = {{
                "id": (entry.findtext("atom:id", "", ns) or href).strip(),
                "title": (entry.findtext("atom:title", "", ns) or "").strip(),
                "url": href.strip(),
                "published": (entry.findtext("atom:updated", "", ns) or "").strip(),
            }}
            rec = {{k: raw.get(v, "") for k, v in field_map.items()}} if field_map else raw
            if rec.get(DEDUP_KEY) or rec.get("title"):
                out.append(rec)
    return out


def _parse_hydration_payload(raw_html: str, hydration_key: str) -> Any:
    if hydration_key == "__NEXT_DATA__":
        m = re.search(r'<script[^>]+id=["\\']__NEXT_DATA__["\\'][^>]*>([\\s\\S]*?)</script>', raw_html, re.IGNORECASE)
        if m:
            return json.loads(m.group(1).strip())
    if hydration_key == "application/ld+json":
        m = re.search(r'<script[^>]+type=["\\']application/ld\\+json["\\'][^>]*>([\\s\\S]*?)</script>', raw_html, re.IGNORECASE)
        if m:
            return json.loads(m.group(1).strip())
    pat = r"window\\." + re.escape(hydration_key) + r"\\s*=\\s*(\\{{[\\s\\S]*?\\}})\\s*;"
    m = re.search(pat, raw_html)
    if m:
        return json.loads(m.group(1))
    raise ValueError(f"Hydration key '{{hydration_key}}' not found in HTML")


def _parse_html_records(raw_html: str, schema: dict[str, Any]) -> list[dict[str, Any]]:
    """Declarative stdlib HTML extractor using item_regex or anchor fallback."""
    cleaned = prune_html(raw_html)
    item_pat = schema.get("html_item_regex", "")
    field_pats: dict[str, str] = schema.get("html_field_regexes", {{}})
    out: list[dict[str, Any]] = []
    if item_pat:
        for blk in re.findall(item_pat, cleaned, re.IGNORECASE | re.DOTALL):
            rec: dict[str, Any] = {{}}
            for fname, fpat in field_pats.items():
                m = re.search(fpat, blk, re.IGNORECASE | re.DOTALL)
                val = m.group(1) if (m and m.lastindex) else (m.group(0) if m else "")
                rec[fname] = html_lib.unescape(re.sub(r"<[^>]+>", "", val)).strip()
            if any(rec.values()):
                out.append(rec)
    else:
        for idx, (href, label) in enumerate(re.findall(r'<a[^>]+href=["\\']([^"\\']+)["\\'][^>]*>([\\s\\S]*?)</a>', cleaned, re.IGNORECASE), start=1):
            title = html_lib.unescape(re.sub(r"<[^>]+>", "", label)).strip()
            if title:
                out.append({{"id": str(idx), "title": title, "url": href.strip()}})
    return out


def _with_query_param(url: str, param: str, val: Any) -> str:
    parts = urllib.parse.urlsplit(url)
    qs = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    qs[param] = str(val)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(qs), parts.fragment))


def validate_batch(records: list[dict[str, Any]]) -> None:
    if not records:
        print("[DRIFT] 0 records extracted", file=sys.stderr)
        sys.exit(1)
    bad = sum(1 for r in records if any(r.get(f) in (None, "") for f in REQUIRED_FIELDS))
    if bad / len(records) > 0.20:
        print(f"[DRIFT] {{bad}}/{{len(records)}} records missing required fields {{REQUIRED_FIELDS}}", file=sys.stderr)
        sys.exit(1)
    all_text = "".join(str(v) for r in records for v in r.values() if isinstance(v, str))
    if all_text and (all_text.count("\\ufffd") / len(all_text)) > 0.01:
        print("[DRIFT] Encoding corruption (>1% U+FFFD replacement chars)", file=sys.stderr)
        sys.exit(1)


def _record_hash(rec: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(rec, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()[:16]


def load_seen_keys(out_path: Path, fmt: str) -> set[str]:
    seen: set[str] = set()
    if not out_path.exists():
        return seen
    if fmt == "jsonl":
        for line in out_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                if obj.get(DEDUP_KEY) is not None:
                    seen.add(str(obj[DEDUP_KEY]))
            except json.JSONDecodeError:
                continue
    elif fmt == "csv":
        with out_path.open("r", encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                if row.get(DEDUP_KEY):
                    seen.add(str(row[DEDUP_KEY]))
    elif fmt == "sqlite":
        conn = sqlite3.connect(str(out_path))
        try:
            for (k,) in conn.execute("SELECT dedup_key FROM records"):
                if k is not None:
                    seen.add(str(k))
        except sqlite3.Error:
            pass
        finally:
            conn.close()
    elif fmt == "md":
        lines = out_path.read_text(encoding="utf-8").splitlines()
        headers: list[str] = []
        key_idx = -1
        bullet_prefix = f"- **{{DEDUP_KEY}}**: "
        for line in lines:
            stripped = line.strip()
            if stripped.startswith("|") and stripped.endswith("|"):
                cells = _md_split_row(stripped)
                if not headers:
                    headers = cells
                    if DEDUP_KEY in headers:
                        key_idx = headers.index(DEDUP_KEY)
                    continue
                if all(re.fullmatch(r":?--+:?", c) for c in cells if c):
                    continue
                if 0 <= key_idx < len(cells) and cells[key_idx]:
                    seen.add(cells[key_idx])
            elif stripped.startswith(bullet_prefix):
                val = stripped[len(bullet_prefix):].strip().strip("`")
                if val:
                    seen.add(val)
    return seen


def _md_format_value(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, (dict, list)):
        return json.dumps(val, ensure_ascii=False, separators=(",", ":"))
    return str(val)


def _md_escape_cell(val: Any) -> str:
    text = _md_format_value(val)
    text = text.replace("\\r\\n", "\\n").replace("\\r", "\\n")
    text = text.replace("|", "\\\\|").replace("\\n", "<br>")
    return text


def _md_split_row(line: str) -> list[str]:
    inner = line.strip()
    if inner.startswith("|"):
        inner = inner[1:]
    if inner.endswith("|") and not inner.endswith("\\\\|"):
        inner = inner[:-1]
    parts = re.split(r"(?<!\\\\)\\|", inner)
    return [c.replace("\\\\|", "|").strip() for c in parts]


def track_changes(state_path: Path, records: list[dict[str, Any]], deltas_path: Path | None = None) -> dict[str, Any]:
    prev_raw: dict[str, Any] = json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {{}}
    curr_map = {{str(r[DEDUP_KEY]): r for r in records if r.get(DEDUP_KEY) is not None}}
    added: list[str] = []
    updated: list[str] = []
    removed: list[str] = []
    deltas: list[dict[str, Any]] = []

    for k, rec in curr_map.items():
        h = _record_hash(rec)
        if k not in prev_raw:
            added.append(k)
            deltas.append({{"event": "added", "key": k, "before": None, "after": rec}})
        else:
            prev_entry = prev_raw[k]
            prev_h = prev_entry["hash"] if isinstance(prev_entry, dict) else prev_entry
            if prev_h != h:
                updated.append(k)
                deltas.append({{"event": "updated", "key": k, "before": prev_entry.get("record") if isinstance(prev_entry, dict) else None, "after": rec}})
    for k, prev_entry in prev_raw.items():
        if k not in curr_map:
            removed.append(k)
            deltas.append({{"event": "removed", "key": k, "before": prev_entry.get("record") if isinstance(prev_entry, dict) else None, "after": None}})

    state_path.parent.mkdir(parents=True, exist_ok=True)
    new_state = {{k: {{"hash": _record_hash(r), "record": r}} for k, r in curr_map.items()}}
    state_path.write_text(json.dumps(new_state, ensure_ascii=False, indent=2), encoding="utf-8")

    if deltas_path is not None and deltas:
        deltas_path.parent.mkdir(parents=True, exist_ok=True)
        with deltas_path.open("a", encoding="utf-8") as dfh:
            for d in deltas:
                dfh.write(json.dumps(d, ensure_ascii=False) + "\\n")

    return {{"added": len(added), "updated": len(updated), "removed": len(removed), "changed_keys": added + updated}}


def write_records(out_path: Path, records: list[dict[str, Any]], fmt: str, append: bool, md_style: str = "table") -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "jsonl":
        mode = "a" if append and out_path.exists() else "w"
        with out_path.open(mode, encoding="utf-8") as fh:
            for rec in records:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\\n")
    elif fmt == "csv":
        exists = append and out_path.exists() and out_path.stat().st_size > 0
        if exists:
            with out_path.open("r", encoding="utf-8", newline="") as rf:
                fieldnames = next(csv.reader(rf), list(REQUIRED_FIELDS))
        else:
            fieldnames = list(records[0].keys()) if records else list(REQUIRED_FIELDS)
        with out_path.open("a" if exists else "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
            if not exists:
                writer.writeheader()
            writer.writerows(records)
    elif fmt == "sqlite":
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn = sqlite3.connect(str(out_path))
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS records ("
                "dedup_key TEXT PRIMARY KEY, "
                "first_seen_at TEXT NOT NULL, "
                "last_seen_at TEXT NOT NULL, "
                "updated_at TEXT NOT NULL, "
                "data_json TEXT NOT NULL)"
            )
            for rec in records:
                k = str(rec.get(DEDUP_KEY, ""))
                if not k:
                    continue
                dj = json.dumps(rec, ensure_ascii=False, sort_keys=True)
                row = conn.execute("SELECT data_json FROM records WHERE dedup_key = ?", (k,)).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO records (dedup_key, first_seen_at, last_seen_at, updated_at, data_json) VALUES (?, ?, ?, ?, ?)",
                        (k, now_iso, now_iso, now_iso, dj),
                    )
                elif row[0] != dj:
                    conn.execute(
                        "UPDATE records SET last_seen_at = ?, updated_at = ?, data_json = ? WHERE dedup_key = ?",
                        (now_iso, now_iso, dj, k),
                    )
                else:
                    conn.execute("UPDATE records SET last_seen_at = ? WHERE dedup_key = ?", (now_iso, k))
            conn.commit()
        finally:
            conn.close()
    elif fmt == "md":
        if not records:
            return
        exists = append and out_path.exists() and out_path.stat().st_size > 0
        if md_style == "sections":
            needs_nl = False
            if exists:
                raw_existing = out_path.read_text(encoding="utf-8")
                needs_nl = bool(raw_existing) and not raw_existing.endswith("\\n")
            with out_path.open("a" if exists else "w", encoding="utf-8") as fh:
                if not exists:
                    fh.write(f"---\\nsite: {{SITE_SLUG}}\\ndedup_key: {{DEDUP_KEY}}\\n---\\n")
                elif needs_nl:
                    fh.write("\\n")
                for rec in records:
                    heading_raw = rec.get("title") or rec.get("name") or rec.get(DEDUP_KEY) or "Record"
                    heading = str(heading_raw).replace("\\r\\n", " ").replace("\\n", " ").strip()
                    fh.write(f"\\n## {{heading}}\\n\\n")
                    for k, v in rec.items():
                        if isinstance(v, (dict, list)):
                            fh.write(f"- **{{k}}**: `{{json.dumps(v, ensure_ascii=False, separators=(',', ':'))}}`\\n")
                        elif v is None:
                            fh.write(f"- **{{k}}**: \\n")
                        else:
                            sval = str(v).replace("\\r\\n", "\\n").replace("\\r", "\\n")
                            if "\\n" in sval:
                                fh.write(f"- **{{k}}**:\\n")
                                for subline in sval.split("\\n"):
                                    fh.write(f"  {{subline}}\\n")
                            else:
                                fh.write(f"- **{{k}}**: {{sval}}\\n")
        else:
            fieldnames: list[str] = []
            needs_nl = False
            if exists:
                raw_existing = out_path.read_text(encoding="utf-8")
                needs_nl = bool(raw_existing) and not raw_existing.endswith("\\n")
                for line in raw_existing.splitlines():
                    st = line.strip()
                    if st.startswith("|") and st.endswith("|"):
                        fieldnames = _md_split_row(st)
                        break
            if not fieldnames:
                seen_cols: set[str] = set()
                for rec in records:
                    for col in rec.keys():
                        if col not in seen_cols:
                            seen_cols.add(col)
                            fieldnames.append(col)
                if not fieldnames:
                    fieldnames = list(REQUIRED_FIELDS)
            with out_path.open("a" if exists else "w", encoding="utf-8") as fh:
                if not exists:
                    fh.write("| " + " | ".join(_md_escape_cell(f) for f in fieldnames) + " |\\n")
                    fh.write("| " + " | ".join("---" for _ in fieldnames) + " |\\n")
                elif needs_nl:
                    fh.write("\\n")
                for rec in records:
                    fh.write("| " + " | ".join(_md_escape_cell(rec.get(f)) for f in fieldnames) + " |\\n")


def extract_records(limit: int = 20, seen_keys: set[str] | None = None, stream_out: Path | None = None) -> list[dict[str, Any]]:
    """Declarative multi-mode extractor (json/hydration/rss/html + headers + transforms + detail fan-out + pagination)."""
    schema = load_schema()
    stype = schema.get("source_type", SOURCE_TYPE)
    items_path = schema.get("items_path", DEFAULT_ITEMS_PATH)
    field_map: dict[str, str] = schema.get("fields", {{}})
    transforms_cfg: dict[str, Any] = schema.get("transforms", {{}})
    detail_cfg: dict[str, Any] | None = schema.get("detail") or None
    req_headers = _expand_env_headers(schema.get("headers"))
    method = str(schema.get("method", "GET")).upper()
    seed_url = schema.get("seed_url", "")
    if seed_url:
        fetch_text(seed_url, headers=req_headers)

    pag = schema.get("pagination", {{}}) or {{}}
    pag_type = str(pag.get("type", "none")).lower()
    pag_param = str(pag.get("param", "page"))
    pag_start = int(pag.get("start", 1))
    pag_step = int(pag.get("step", 1))
    max_pages = int(pag.get("max_pages", 10 if pag_type != "none" else 1))
    cursor_path = str(pag.get("cursor_path", ""))
    post_tmpl = str(schema.get("post_body_template", ""))

    out: list[dict[str, Any]] = []
    cursor: str | None = None
    next_url: str | None = START_URL
    page_val = pag_start

    for page_idx in range(max_pages):
        req_url = next_url or START_URL
        req_body: str | None = None
        if pag_type in ("page", "offset"):
            if method == "POST" and post_tmpl:
                req_body = post_tmpl.replace("{{page}}", str(page_val)).replace("{{offset}}", str(page_val))
            else:
                req_url = _with_query_param(START_URL, pag_param, page_val)
        elif pag_type == "cursor":
            if method == "POST" and post_tmpl:
                req_body = post_tmpl.replace("{{cursor}}", str(cursor or ""))
            elif cursor:
                req_url = _with_query_param(START_URL, pag_param, cursor)
        elif method == "POST" and post_tmpl:
            req_body = post_tmpl

        raw_text = fetch_text(req_url, method=method, headers=req_headers, body=req_body)
        if stype == "rss":
            page_records = _parse_rss_records(raw_text, field_map)
        elif stype == "html":
            page_records = _parse_html_records(raw_text, schema)
        else:
            payload = _parse_hydration_payload(raw_text, schema.get("hydration_key", "__NEXT_DATA__")) if stype == "hydration" else json.loads(raw_text)
            if isinstance(payload, dict) and set(k.lower() for k in payload.keys()).issubset({{"error", "errors", "message", "code"}}) and any(k.lower() in ("error", "errors") for k in payload.keys()):
                print(f"[DRIFT] Error-only JSON payload: {{payload}}", file=sys.stderr)
                sys.exit(1)
            items = get_by_path(payload, items_path, []) if items_path else payload
            if not isinstance(items, list):
                print(f"[DRIFT] Expected list at '{{items_path}}'", file=sys.stderr)
                sys.exit(1)
            page_records = [({{k: get_by_path(it, path) for k, path in field_map.items()}} if field_map else dict(it)) for it in items]
            if pag_type == "cursor" and cursor_path:
                cursor = str(get_by_path(payload, cursor_path, "") or "")
            elif pag_type == "next_url" and cursor_path:
                raw_next = str(get_by_path(payload, cursor_path, "") or "").strip()
                next_url = urllib.parse.urljoin(START_URL, raw_next) if raw_next else ""

        if not page_records:
            break

        hit_seen = False
        batch_new: list[dict[str, Any]] = []
        for rec in page_records:
            _apply_fallbacks(rec, schema)
            _apply_transforms(rec, transforms_cfg)
            key = str(rec.get(DEDUP_KEY, ""))
            if seen_keys is not None and key and key in seen_keys:
                hit_seen = True
                break
            batch_new.append(rec)
            if limit > 0 and (len(out) + len(batch_new)) >= limit:
                break

        if detail_cfg and batch_new:
            batch_new = _enrich_detail_records(batch_new, detail_cfg, req_headers)

        if stream_out is not None and batch_new:
            write_records(stream_out, batch_new, "jsonl", append=True)

        out.extend(batch_new)
        if limit > 0 and len(out) >= limit:
            return out[:limit]
        if hit_seen or pag_type == "none":
            break
        if pag_type == "cursor" and not cursor:
            break
        if pag_type == "next_url" and not next_url:
            break
        page_val += pag_step
    return out


def run_self_test() -> int:
    sample = extract_records(limit=3)
    validate_batch(sample)
    keys = [str(r[DEDUP_KEY]) for r in sample]
    if len(keys) != len(set(keys)):
        print("[DRIFT] Duplicate dedup keys in self-test sample", file=sys.stderr)
        return 1
    print(json.dumps({{"status": "PASS", "count": len(sample), "sample": sample[0]}}, ensure_ascii=False))
    return 0


def main() -> int:
    global _REQUEST_DELAY, _SAVE_CACHE_DIR, _FROM_CACHE_DIR, _FROM_FILE_PATH, _ETAG_PATH
    p = argparse.ArgumentParser(description=f"Repeatable extractor for {{SITE_SLUG}}")
    p.add_argument("--out", default="data.jsonl")
    p.add_argument("--format", choices=["jsonl", "csv", "sqlite", "md"], default="jsonl")
    p.add_argument("--md-style", choices=["table", "sections"], default="table", help="Markdown layout when --format md (table or sections)")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--resume", action="store_true")
    p.add_argument("--stream", action="store_true", help="Flush each page to jsonl immediately for crash resilience")
    p.add_argument("--track-changes", action="store_true", help="Track added/updated/removed via .state.json")
    p.add_argument("--emit-deltas", default="", help="Append structured added/updated/removed JSONL deltas to path")
    p.add_argument("--use-etag", action="store_true", help="Send If-None-Match/If-Modified-Since via .etag.json")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--stdout-json", action="store_true", help="Print extracted records as JSON array to stdout")
    p.add_argument("--delay", type=float, default={default_delay})
    p.add_argument("--save-cache", default="")
    p.add_argument("--from-cache", default="")
    p.add_argument("--from-file", default="", help="Extract from a local HTML/JSON/XML snapshot offline with zero network calls")
    args = p.parse_args()

    _SAVE_CACHE_DIR = Path(args.save_cache) if args.save_cache else None
    _FROM_CACHE_DIR = Path(args.from_cache) if args.from_cache else None
    _FROM_FILE_PATH = Path(args.from_file) if args.from_file else None
    _REQUEST_DELAY = 0.0 if (args.self_test or _FROM_CACHE_DIR is not None or _FROM_FILE_PATH is not None) else max(0.0, args.delay)

    try:
        if args.self_test:
            return run_self_test()

        out_path = Path(args.out)
        _ETAG_PATH = (out_path.parent / ".etag.json") if args.use_etag else None
        lock_path = out_path.parent / f".{{SITE_SLUG}}.lock"
        with run_lock(lock_path):
            seen = load_seen_keys(out_path, args.format) if (args.resume and not args.track_changes and not args.emit_deltas) else None
            use_stream = bool(args.stream and args.format == "jsonl" and not args.stdout_json and not args.track_changes and not args.emit_deltas)
            if use_stream and not args.resume and out_path.exists():
                out_path.unlink()
            try:
                records = extract_records(limit=args.limit, seen_keys=seen, stream_out=(out_path if use_stream else None))
            except NotModifiedError:
                print(json.dumps({{"status": "PASS", "not_modified": True, "fetched": 0, "written": 0, "out": str(out_path)}}))
                return 0
            if not records and args.resume and seen:
                print(json.dumps({{"status": "PASS", "fetched": 0, "written": 0, "out": str(out_path), "watermark_hit": True}}))
                return 0
            validate_batch(records)

            if args.stdout_json:
                print(json.dumps(records, ensure_ascii=False))
                return 0

            summary: dict[str, Any] = {{"status": "PASS", "fetched": len(records), "out": str(out_path)}}
            if args.track_changes or args.emit_deltas:
                deltas_p = Path(args.emit_deltas) if args.emit_deltas else None
                diff = track_changes(out_path.parent / ".state.json", records, deltas_path=deltas_p)
                changed_set = set(diff["changed_keys"])
                to_write = [r for r in records if str(r.get(DEDUP_KEY)) in changed_set]
                if to_write:
                    write_records(out_path, to_write, args.format, append=True, md_style=args.md_style)
                summary.update({{"written": len(to_write), "added": diff["added"], "updated": diff["updated"], "removed": diff["removed"]}})
            else:
                fresh = [r for r in records if seen is None or str(r.get(DEDUP_KEY)) not in seen]
                if fresh and not use_stream:
                    write_records(out_path, fresh, args.format, append=args.resume, md_style=args.md_style)
                summary["written"] = len(fresh)
                if use_stream:
                    summary["streamed"] = True
            print(json.dumps(summary, ensure_ascii=False))
            return 0
    except (json.JSONDecodeError, KeyError, TypeError, ValueError, ET.ParseError) as exc:
        print(f"[DRIFT] Parse or schema error: {{exc}}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
'''


def cmd_scaffold(args: argparse.Namespace, workdir: Path) -> int:
    slug = args.slug.strip()
    if not slug_safe(slug):
        return emit(EXIT_CONFIG, "scaffold", error=f"Invalid slug '{slug}' (use lowercase a-z, 0-9, -, _)")

    bundle_dir = workdir / "scrapers" / slug
    if bundle_dir.exists() and not args.overwrite:
        return emit(EXIT_CONFIG, "scaffold", error=f"Bundle already exists: {bundle_dir} (pass --overwrite to replace)")
    bundle_dir.mkdir(parents=True, exist_ok=True)

    req_fields = [f.strip() for f in args.required_fields.split(",") if f.strip()]
    if not req_fields:
        return emit(EXIT_CONFIG, "scaffold", error="--required-fields must list at least one field")
    auth_envs = [e.strip() for e in (args.auth_env_vars or "").split(",") if e.strip()]

    def _parse_opt_json(raw: str, flag_name: str, default: Any) -> tuple[Any, str | None]:
        if not raw:
            return default, None
        try:
            return json.loads(raw), None
        except json.JSONDecodeError as exc:
            return None, f"Invalid {flag_name} JSON: {exc}"

    fields_map, err = _parse_opt_json(args.fields_map, "--fields-map", {f: f for f in req_fields})
    if err:
        return emit(EXIT_CONFIG, "scaffold", error=err)
    pagination_cfg, err = _parse_opt_json(args.pagination, "--pagination", {"type": "none"})
    if err:
        return emit(EXIT_CONFIG, "scaffold", error=err)
    fallbacks_cfg, err = _parse_opt_json(args.fallbacks, "--fallbacks", {})
    if err:
        return emit(EXIT_CONFIG, "scaffold", error=err)
    headers_cfg, err = _parse_opt_json(getattr(args, "headers", ""), "--headers", {})
    if err:
        return emit(EXIT_CONFIG, "scaffold", error=err)
    transforms_cfg, err = _parse_opt_json(getattr(args, "transforms", ""), "--transforms", {})
    if err:
        return emit(EXIT_CONFIG, "scaffold", error=err)
    detail_cfg, err = _parse_opt_json(getattr(args, "detail", ""), "--detail", None)
    if err:
        return emit(EXIT_CONFIG, "scaffold", error=err)

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    files_written: list[str] = []

    skill_md = f"""---
name: {slug}
description: Repeatable data extractor for {args.site}. Runs extract.py directly at zero LLM token cost, validates output via embedded exit codes (0/1/2/3/4), and self-repairs on layout drift.
---

# {slug}

Extracts structured records ({", ".join(req_fields)}) from `{args.url}` using `{args.tier}`.

## Copy-Paste Handoff Prompt

Upload this folder (or zip) to any LLM with a Linux sandbox and paste:

> Read `SKILL.md` in `{slug}`, run `python3 extract.py --limit 20 --format csv --out data.csv`, and return the CSV file. If it exits 1, follow Repair Mode.

## Run Mode

```bash
python3 extract.py --self-test
python3 extract.py --limit 50 --out data.jsonl --format jsonl --resume --use-etag
python3 extract.py --limit 50 --out data.jsonl --format jsonl --track-changes --emit-deltas deltas.jsonl
python3 extract.py --limit 50 --out data.md --format md --md-style table
```

- `EXIT 0` (`PASS`): Extraction and schema checks passed.
- `EXIT 1` (`DRIFT`): Layout/API changed. Follow Repair Mode.
- `EXIT 2` (`BLOCKED`): WAF, CAPTCHA, or login wall. Stop and report.
- `EXIT 3` (`UNREACHABLE`): Transient DNS/timeout/5xx error. Retry later; do not edit code.
- `EXIT 4` (`CONFIG_ERROR`): Invalid arguments or active run lock.
"""
    atomic_write_text(bundle_dir / "SKILL.md", skill_md)
    files_written.append("SKILL.md")

    manifest = {
        "name": slug,
        "version": ENGINE_VERSION,
        "site": args.site,
        "start_url": args.url,
        "tier": args.tier,
        "runtime": "python3-stdlib",
        "source_type": args.source_type,
        "dedup_key": args.dedup_key,
        "required_fields": req_fields,
        "params": {
            "limit": "int", "format": "jsonl|csv|sqlite|md", "md_style": "table|sections", "resume": "bool",
            "track_changes": "bool", "emit_deltas": "path", "use_etag": "bool", "delay": "float",
        },
        "auth_env_vars": auth_envs,
        "last_verified": today,
    }
    atomic_write_json(bundle_dir / "manifest.json", manifest)
    files_written.append("manifest.json")

    extract_src = _render_extract_py(
        slug=slug,
        start_url=args.url,
        dedup_key=args.dedup_key,
        required_fields=req_fields,
        source_type=args.source_type,
        items_path=args.items_path or "",
        default_delay=args.delay,
    )
    atomic_write_text(bundle_dir / "extract.py", extract_src)
    files_written.append("extract.py")

    schema_obj: dict[str, Any] = {
        "version": SCHEMA_VERSION,
        "source_type": args.source_type,
        "items_path": args.items_path or "",
        "fields": fields_map,
        "pagination": pagination_cfg,
        "field_fallbacks": fallbacks_cfg,
    }
    if args.hydration_key:
        schema_obj["hydration_key"] = args.hydration_key
    if headers_cfg:
        schema_obj["headers"] = headers_cfg
    if transforms_cfg:
        schema_obj["transforms"] = transforms_cfg
    if detail_cfg:
        schema_obj["detail"] = detail_cfg
    atomic_write_json(bundle_dir / "schema.json", schema_obj)
    files_written.append("schema.json")

    atomic_write_text(
        bundle_dir / "memory.md",
        f"# Drift & Incident Memory ({slug})\n\n- {today}: Scaffolded v3.0 declarative bundle (`{args.tier}`, `{args.source_type}`).\n",
    )
    files_written.append("memory.md")

    atomic_write_json(
        bundle_dir / "config.example.json",
        {"default_limit": 20, "default_format": "jsonl", "default_delay": args.delay, "auth_env_vars": auth_envs},
    )
    files_written.append("config.example.json")

    atomic_write_text(
        bundle_dir / ".gitignore",
        ".env\n.cache/\ncookies.json\n*.jsonl\n*.csv\n*.db\n*.bak\n*.har\n.state.json\n.etag.json\n.baseline.json\n*.lock\n__pycache__/\n",
    )
    files_written.append(".gitignore")

    reg_path = workdir / "scrapers" / "registry.json"
    with file_lock(workdir / "scrapers" / ".registry.lock"):
        if reg_path.is_file():
            reg = json.loads(reg_path.read_text(encoding="utf-8"))
        else:
            reg = {"version": ENGINE_VERSION, "scrapers": []}
        entries = [s for s in reg.get("scrapers", []) if s.get("slug") != slug]
        entries.append({
            "slug": slug,
            "domain": args.site,
            "path": f"scrapers/{slug}",
            "tier": args.tier,
            "last_verified": today,
        })
        reg["version"] = ENGINE_VERSION
        reg["scrapers"] = sorted(entries, key=lambda x: x["slug"])
        atomic_write_json(reg_path, reg)

    return emit(
        EXIT_PASS,
        "scaffold",
        data={
            "slug": slug,
            "bundle_dir": str(bundle_dir.relative_to(workdir)),
            "files_written": files_written,
            "registry_updated": str(reg_path.relative_to(workdir)),
        },
    )


# ---------------------------------------------------------------------------
# Subcommand 6: check (Stateful Baseline-Diff Drift Detector)
# ---------------------------------------------------------------------------

def _is_empty_val(val: Any) -> bool:
    return val is None or val == "" or val == [] or val == {}


def _field_profile(records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    n = len(records)
    if n == 0:
        return {}
    keys: set[str] = set()
    for r in records:
        keys.update(r.keys())
    profile: dict[str, dict[str, Any]] = {}
    for k in sorted(keys):
        nonempty = [r.get(k) for r in records if not _is_empty_val(r.get(k))]
        fill_rate = len(nonempty) / n
        type_counts: dict[str, int] = {}
        str_vals: set[str] = set()
        for v in nonempty:
            tname = _value_type_name(v)
            type_counts[tname] = type_counts.get(tname, 0) + 1
            if isinstance(v, str):
                str_vals.add(v.strip())
        dom_type = max(type_counts, key=lambda t: type_counts[t]) if type_counts else "null"
        dom_share = (type_counts[dom_type] / len(nonempty)) if nonempty else 0.0
        distinct_ratio = (len(str_vals) / len(nonempty)) if (nonempty and dom_type == "str") else 1.0
        profile[k] = {
            "fill_rate": round(fill_rate, 4),
            "dominant_type": dom_type,
            "dominant_share": round(dom_share, 4),
            "distinct_ratio": round(distinct_ratio, 4),
            "distinct_count": len(str_vals) if dom_type == "str" else len(nonempty),
        }
    return profile


def _run_bundle_records(bundle_dir: Path, limit: int, timeout: int, extra_args: list[str] | None = None) -> tuple[int, list[dict[str, Any]], str]:
    extract_py = bundle_dir / "extract.py"
    if not extract_py.is_file():
        return EXIT_CONFIG, [], f"Missing {extract_py}"
    cmd = [sys.executable, str(extract_py), "--limit", str(limit), "--stdout-json"] + (extra_args or [])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=str(bundle_dir))
    except subprocess.TimeoutExpired:
        return EXIT_UNREACHABLE, [], f"Timed out after {timeout}s"
    if proc.returncode != 0:
        return proc.returncode, [], (proc.stderr or proc.stdout).strip()[-400:]
    raw_out = proc.stdout.strip()
    if not raw_out:
        return EXIT_DRIFT, [], "Empty stdout from extract.py"
    try:
        parsed = json.loads(raw_out)
    except json.JSONDecodeError:
        lines = [ln for ln in raw_out.splitlines() if ln.strip()]
        try:
            parsed = [json.loads(ln) for ln in lines]
        except json.JSONDecodeError as exc:
            return EXIT_DRIFT, [], f"Non-JSON output: {exc}"
    if is_error_only_payload(parsed):
        return EXIT_DRIFT, [], f"Error-only payload: {parsed}"
    if isinstance(parsed, dict):
        _, recs = infer_data_list(parsed)
        records = recs if recs else [parsed]
    elif isinstance(parsed, list):
        records = [x for x in parsed if isinstance(x, dict)]
    else:
        return EXIT_DRIFT, [], "Unexpected JSON root type"
    return EXIT_PASS, records, ""


def compare_against_baseline(
    baseline: dict[str, Any],
    records: list[dict[str, Any]],
    required_fields: list[str],
    dedup_key: str,
) -> tuple[list[dict[str, Any]], int | None, int | None]:
    findings: list[dict[str, Any]] = []
    prev_count = int(baseline.get("count", 0))
    curr_count = len(records)

    if prev_count > 0 and curr_count == 0:
        findings.append({"code": "no_items", "field": None, "baseline_value": prev_count, "current_value": 0, "message": "Nonempty list became empty"})
        return findings, None, None
    if prev_count >= 2 and curr_count <= prev_count * 0.5:
        findings.append({"code": "fewer_items", "field": None, "baseline_value": prev_count, "current_value": curr_count, "message": f"Item count dropped >=50% ({prev_count} -> {curr_count})"})

    curr_prof = _field_profile(records)
    base_fields: dict[str, dict[str, Any]] = baseline.get("fields", {})
    for fname, bstat in base_fields.items():
        if float(bstat.get("fill_rate", 0.0)) < 0.5:
            continue
        cstat = curr_prof.get(fname)
        if not cstat or cstat["fill_rate"] == 0.0:
            findings.append({"code": "field_gone", "field": fname, "baseline_value": bstat["fill_rate"], "current_value": 0.0, "message": f"Field '{fname}' disappeared or became 100% empty"})
            continue
        if cstat["fill_rate"] < float(bstat["fill_rate"]) * 0.5:
            findings.append({"code": "field_emptier", "field": fname, "baseline_value": bstat["fill_rate"], "current_value": cstat["fill_rate"], "message": f"Field '{fname}' fill rate halved ({bstat['fill_rate']:.0%} -> {cstat['fill_rate']:.0%})"})
        if float(bstat.get("dominant_share", 0.0)) >= 0.90:
            btype = bstat.get("dominant_type")
            if cstat["dominant_type"] != btype or cstat["dominant_share"] < 0.50:
                findings.append({"code": "field_changed", "field": fname, "baseline_value": btype, "current_value": cstat["dominant_type"], "message": f"Field '{fname}' dominant type flipped ({btype} -> {cstat['dominant_type']})"})
        if (
            bstat.get("dominant_type") == "str"
            and float(bstat.get("distinct_ratio", 0.0)) > 0.50
            and curr_count >= 5
            and cstat.get("distinct_count", 99) == 1
        ):
            findings.append({"code": "field_same", "field": fname, "baseline_value": bstat["distinct_ratio"], "current_value": 1, "message": f"Previously varied text field '{fname}' collapsed to a single identical value across {curr_count} items"})

    html_hits = detect_html_in_values(records)
    for fname, cnt in html_hits.items():
        findings.append({"code": "html_in_values", "field": fname, "baseline_value": 0, "current_value": cnt, "message": f"Field '{fname}' contains raw HTML tags/entities in {cnt}/{curr_count} records"})

    all_text = "".join(str(v) for r in records for v in r.values() if isinstance(v, str))
    if all_text and encoding_corruption_ratio(all_text) > 0.01:
        findings.append({"code": "encoding_corruption", "field": None, "baseline_value": 0.0, "current_value": round(encoding_corruption_ratio(all_text), 4), "message": "Decoded values exceed 1% U+FFFD replacement characters"})

    bad_req = sum(1 for r in records if any(_is_empty_val(r.get(f)) for f in required_fields))
    if curr_count > 0 and bad_req / curr_count > 0.20:
        findings.append({"code": "missing_required", "field": None, "baseline_value": 0, "current_value": bad_req, "message": f"{bad_req}/{curr_count} records missing required fields"})

    prev_ids = set(baseline.get("id_hashes", []))
    curr_ids = {sha256_short(str(r[dedup_key]), 12) for r in records if r.get(dedup_key) is not None}
    added = len(curr_ids - prev_ids) if (prev_ids and curr_ids) else None
    removed = len(prev_ids - curr_ids) if (prev_ids and curr_ids) else None
    return findings, added, removed


def cmd_check(args: argparse.Namespace, workdir: Path) -> int:
    bundle_dir = workdir / "scrapers" / args.slug
    manifest_path = bundle_dir / "manifest.json"
    if not manifest_path.is_file():
        return emit(EXIT_CONFIG, "check", error=f"Bundle manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    dedup_key = manifest.get("dedup_key", "id")
    req_fields = manifest.get("required_fields", [])

    extra = args.args.split() if args.args else []
    rc, records, err = _run_bundle_records(bundle_dir, args.limit, args.timeout, extra)
    if rc != EXIT_PASS:
        return emit(rc, "check", data={"slug": args.slug}, error=err)

    args_hash = sha256_short(" ".join(extra), 12) if extra else "default"
    base_name = ".baseline.json" if args_hash == "default" else f".baseline.{args_hash}.json"
    base_path = workdir / "outputs" / args.slug / base_name

    curr_profile = _field_profile(records)
    new_baseline = {
        "schema_version": SCHEMA_VERSION,
        "slug": args.slug,
        "args_hash": args_hash,
        "updated_at": utc_now(),
        "dedup_key": dedup_key,
        "count": len(records),
        "id_hashes": sorted({sha256_short(str(r[dedup_key]), 12) for r in records if r.get(dedup_key) is not None}),
        "fields": curr_profile,
    }

    with file_lock(base_path.parent / ".baseline.lock"):
        if not base_path.is_file():
            init_findings, _, _ = compare_against_baseline({"count": 0, "fields": {}}, records, req_fields, dedup_key)
            if init_findings and not args.accept_baseline:
                return emit(
                    EXIT_DRIFT,
                    "check",
                    data={"slug": args.slug, "baseline_path": str(base_path), "baseline_action": "drifted", "count": len(records), "findings": init_findings},
                )
            atomic_write_json(base_path, new_baseline)
            return emit(
                EXIT_PASS,
                "check",
                data={
                    "slug": args.slug,
                    "baseline_path": str(base_path),
                    "baseline_action": "created",
                    "count": len(records),
                    "previous_count": None,
                    "added": len(records),
                    "removed": 0,
                    "findings": [],
                    "sample": records[0] if records else None,
                },
            )

        prev_base = json.loads(base_path.read_text(encoding="utf-8"))
        findings, added, removed = compare_against_baseline(prev_base, records, req_fields, dedup_key)
        if findings and not args.accept_baseline:
            return emit(
                EXIT_DRIFT,
                "check",
                data={
                    "slug": args.slug,
                    "baseline_path": str(base_path),
                    "baseline_action": "drifted",
                    "count": len(records),
                    "previous_count": prev_base.get("count"),
                    "added": added,
                    "removed": removed,
                    "findings": findings,
                    "sample": records[0] if records else None,
                },
            )

        action = "accepted" if (findings and args.accept_baseline) else "matched"
        atomic_write_json(base_path, new_baseline)
        return emit(
            EXIT_PASS,
            "check",
            data={
                "slug": args.slug,
                "baseline_path": str(base_path),
                "baseline_action": action,
                "count": len(records),
                "previous_count": prev_base.get("count"),
                "added": added,
                "removed": removed,
                "findings": findings,
                "sample": records[0] if records else None,
            },
        )


# ---------------------------------------------------------------------------
# Subcommand 7: verify-pagination
# ---------------------------------------------------------------------------

def cmd_verify_pagination(args: argparse.Namespace, workdir: Path) -> int:
    bundle_dir = workdir / "scrapers" / args.slug
    manifest_path = bundle_dir / "manifest.json"
    if not manifest_path.is_file():
        return emit(EXIT_CONFIG, "verify-pagination", error=f"Bundle manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    dedup_key = manifest.get("dedup_key", "id")

    target_limit = args.min_pages * args.page_size
    rc, records, err = _run_bundle_records(bundle_dir, target_limit, args.timeout)
    if rc != EXIT_PASS:
        return emit(rc, "verify-pagination", data={"slug": args.slug}, error=err)

    keys = [str(r.get(dedup_key, "")) for r in records if r.get(dedup_key) is not None]
    unique_keys = len(set(keys))
    dup_keys = len(keys) - unique_keys
    p1 = set(keys[: args.page_size])
    p2 = set(keys[args.page_size : args.page_size * 2])
    overlap = len(p1 & p2)
    html_fields = sorted(detect_html_in_values(records).keys())

    complete: bool | None = None
    method = "unverified"
    if args.site_total is not None:
        method = "second_source"
        complete = unique_keys >= min(args.site_total, target_limit)
    elif len(records) > args.page_size and overlap == 0 and dup_keys == 0:
        method = "past_the_end" if len(records) < target_limit else "multi_page_disjoint"
        complete = True
    elif len(records) <= args.page_size:
        method = "page_end"
        complete = False if (args.site_total and args.site_total > len(records)) else None

    warnings: list[dict[str, str]] = []
    if html_fields:
        warnings.append({"code": "html_in_values", "message": f"Raw HTML detected in fields: {html_fields}"})
    if dup_keys > 0 or overlap > 0:
        warnings.append({"code": "duplicate_pagination", "message": f"Duplicate keys={dup_keys}, page1/page2 overlap={overlap}"})

    exit_code = EXIT_PASS
    if dup_keys > 0 or overlap > 0 or complete is False:
        exit_code = EXIT_DRIFT
    elif args.min_pages >= 2 and len(records) <= args.page_size and args.site_total is None:
        if not args.allow_single_page:
            exit_code = EXIT_DRIFT
            warnings.append({"code": "incomplete_items", "message": f"Fetched only {len(records)} <= page_size {args.page_size}; pagination unverified"})

    return emit(
        exit_code,
        "verify-pagination",
        data={
            "slug": args.slug,
            "fetched_count": len(records),
            "unique_keys": unique_keys,
            "duplicate_keys": dup_keys,
            "page1_vs_page2_overlap": overlap,
            "completeness": {"complete": complete, "method": method, "site_total": args.site_total},
            "html_in_values_fields": html_fields,
        },
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# Subcommand 8: lint (AST Stdlib-Only + Hygiene + Schema Gate)
# ---------------------------------------------------------------------------

def lint_bundle(bundle_dir: Path, strict: bool = False) -> tuple[int, dict[str, Any], list[dict[str, str]]]:
    errors: list[str] = []
    warnings: list[dict[str, str]] = []
    non_stdlib: list[str] = []
    missing_flags: list[str] = []
    hygiene_hits: list[str] = []
    checks_total = 6
    checks_passed = 0

    if not bundle_dir.is_dir():
        return EXIT_CONFIG, {"errors": [f"Bundle directory missing: {bundle_dir}"]}, []

    present = {f.name for f in bundle_dir.iterdir() if f.is_file()}
    missing_files = sorted(REQUIRED_BUNDLE_FILES - present)
    if missing_files:
        errors.append(f"Missing required bundle files: {missing_files}")
    else:
        checks_passed += 1

    tier = "tier1-http"
    manifest_path = bundle_dir / "manifest.json"
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            tier = str(manifest.get("tier", "tier1-http"))
            for req_k in ("name", "version", "site", "tier", "dedup_key", "required_fields"):
                if req_k not in manifest:
                    errors.append(f"manifest.json missing key '{req_k}'")
            if not any("manifest.json" in e for e in errors):
                checks_passed += 1
        except json.JSONDecodeError as exc:
            errors.append(f"Invalid manifest.json: {exc}")

    schema_path = bundle_dir / "schema.json"
    if schema_path.is_file():
        try:
            json.loads(schema_path.read_text(encoding="utf-8"))
            checks_passed += 1
        except json.JSONDecodeError as exc:
            errors.append(f"Invalid schema.json: {exc}")
    else:
        checks_passed += 1
        if strict:
            warnings.append({"code": "missing_schema_json", "message": "Optional schema.json not present"})

    extract_path = bundle_dir / "extract.py"
    if extract_path.is_file():
        src = extract_path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(src)
            if tier.startswith("tier1"):
                stdlib = getattr(sys, "stdlib_module_names", set()) | {"__future__"}
                imported: set[str] = set()
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            imported.add(alias.name.split(".")[0])
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        imported.add(node.module.split(".")[0])
                non_stdlib = sorted(m for m in imported if m not in stdlib)
                if non_stdlib:
                    errors.append(f"Tier 1 extract.py has non-stdlib imports: {non_stdlib}")
                else:
                    checks_passed += 1
            else:
                checks_passed += 1
        except SyntaxError as exc:
            errors.append(f"extract.py syntax error at line {exc.lineno}: {exc.msg}")

        missing_flags = [fl for fl in MANDATORY_CLI_FLAGS if fl not in src]
        if missing_flags:
            errors.append(f"extract.py missing mandatory CLI flags: {missing_flags}")
        else:
            checks_passed += 1

    for fname in sorted(ALLOWED_BUNDLE_FILES & present):
        txt = (bundle_dir / fname).read_text(encoding="utf-8", errors="ignore")
        if HYGIENE_LEAK_RE.search(txt):
            hygiene_hits.append(fname)
    if hygiene_hits:
        errors.append(f"Secrets, local paths, or unreplaced placeholders found in: {hygiene_hits}")
    else:
        checks_passed += 1

    code = EXIT_DRIFT if (errors or (strict and warnings)) else EXIT_PASS
    return code, {
        "slug": bundle_dir.name,
        "tier": tier,
        "non_stdlib_imports": non_stdlib,
        "missing_cli_flags": missing_flags,
        "hygiene_hits": hygiene_hits,
        "errors": errors,
        "checks_passed": checks_passed,
        "checks_total": checks_total,
    }, warnings


def cmd_lint(args: argparse.Namespace, workdir: Path) -> int:
    bundle_dir = workdir / "scrapers" / args.slug
    code, data, warnings = lint_bundle(bundle_dir, strict=args.strict)
    return emit(code, "lint", data=data, warnings=warnings, error="; ".join(data.get("errors", [])) or None)


# ---------------------------------------------------------------------------
# Subcommand 9: repair-prep (with Auto-Proposed schema.json Rename Patch) & rollback
# ---------------------------------------------------------------------------

def suggest_schema_renames(
    baseline_fields: dict[str, dict[str, Any]],
    new_records: list[dict[str, Any]],
    current_field_map: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Match disappeared baseline fields against newly appeared JSON keys by type + name similarity."""
    if not baseline_fields or not new_records:
        return []
    curr_prof = _field_profile(new_records)
    fmap = current_field_map or {k: k for k in baseline_fields}
    curr_keys = set(curr_prof.keys())
    mapped_sources = set(fmap.values())

    missing_out_fields = [out_k for out_k, src_k in fmap.items() if src_k not in curr_keys]
    candidate_new_keys = sorted(curr_keys - mapped_sources)
    if not missing_out_fields or not candidate_new_keys:
        return []

    suggestions: list[dict[str, Any]] = []
    used_new: set[str] = set()
    for out_k in missing_out_fields:
        bstat = baseline_fields.get(out_k, {})
        btype = bstat.get("dominant_type", "str")
        best_cand = None
        best_score = 0.0
        for nk in candidate_new_keys:
            if nk in used_new:
                continue
            ctype = curr_prof[nk].get("dominant_type", "str")
            type_bonus = 0.40 if ctype == btype else 0.0
            seq_sim = difflib.SequenceMatcher(None, out_k.lower(), nk.lower()).ratio()
            substr_bonus = 0.25 if (out_k.lower() in nk.lower() or nk.lower() in out_k.lower()) else 0.0
            score = min(1.0, type_bonus + seq_sim * 0.55 + substr_bonus)
            if score > best_score:
                best_score = score
                best_cand = nk
        if best_cand and best_score >= 0.55:
            used_new.add(best_cand)
            suggestions.append({
                "field": out_k,
                "old_path": fmap.get(out_k, out_k),
                "suggested_path": best_cand,
                "confidence": round(best_score, 3),
                "type_match": curr_prof[best_cand].get("dominant_type") == btype,
            })
    return suggestions


def cmd_repair_prep(args: argparse.Namespace, workdir: Path) -> int:
    bundle_dir = workdir / "scrapers" / args.slug
    extract_py = bundle_dir / "extract.py"
    if not extract_py.is_file():
        return emit(EXIT_CONFIG, "repair-prep", error=f"Missing {extract_py}")

    backups: list[str] = []
    for fname in ("extract.py", "schema.json"):
        src = bundle_dir / fname
        if src.is_file():
            bak = bundle_dir / f"{fname}.bak"
            shutil.copy2(src, bak)
            backups.append(str(bak.relative_to(workdir)))

    cache_dir = Path(args.cache_dir) if args.cache_dir else (bundle_dir / ".cache")
    cache_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [sys.executable, str(extract_py), "--self-test", "--save-cache", str(cache_dir)],
        capture_output=True,
        text=True,
        timeout=args.timeout,
        cwd=str(bundle_dir),
    )
    stderr_lines = [ln for ln in (proc.stderr or "").splitlines() if ln.strip()][-20:]

    baseline_diff: dict[str, Any] = {}
    suggested_patch: list[dict[str, Any]] = []
    base_path = workdir / "outputs" / args.slug / ".baseline.json"
    schema_path = bundle_dir / "schema.json"
    current_fmap = json.loads(schema_path.read_text(encoding="utf-8")).get("fields") if schema_path.is_file() else None
    pruned_preview = ""
    cached_files = sorted(cache_dir.glob("*.txt"))
    if cached_files:
        raw_cached = cached_files[0].read_text(encoding="utf-8", errors="replace")
        try:
            parsed = json.loads(raw_cached)
            _, recs = infer_data_list(parsed)
            if recs and base_path.is_file():
                base_fields = json.loads(base_path.read_text(encoding="utf-8")).get("fields", {})
                base_keys = set(base_fields.keys())
                curr_keys = set(recs[0].keys())
                baseline_diff = {
                    "missing_keys": sorted(base_keys - curr_keys),
                    "new_keys": sorted(curr_keys - base_keys),
                }
                suggested_patch = suggest_schema_renames(base_fields, recs, current_fmap)
        except json.JSONDecodeError:
            pruned_preview = prune_html(raw_cached, max_chars=2000)

    return emit(
        EXIT_PASS,
        "repair-prep",
        data={
            "slug": args.slug,
            "backups": backups,
            "cache_dir": str(cache_dir.relative_to(workdir)) if cache_dir.is_relative_to(workdir) else str(cache_dir),
            "self_test_exit_code": proc.returncode,
            "stderr_tail": stderr_lines,
            "baseline_diff": baseline_diff,
            "suggested_schema_patch": suggested_patch,
            "pruned_cache_preview": pruned_preview,
        },
    )


def cmd_rollback(args: argparse.Namespace, workdir: Path) -> int:
    bundle_dir = workdir / "scrapers" / args.slug
    if not bundle_dir.is_dir():
        return emit(EXIT_CONFIG, "rollback", error=f"Bundle directory missing: {bundle_dir}")
    restored: list[str] = []
    for fname in ("extract.py", "schema.json"):
        bak = bundle_dir / f"{fname}.bak"
        if bak.is_file():
            shutil.move(str(bak), str(bundle_dir / fname))
            restored.append(fname)
    cache_dir = bundle_dir / ".cache"
    if cache_dir.exists():
        shutil.rmtree(cache_dir, ignore_errors=True)
    if not restored:
        return emit(EXIT_CONFIG, "rollback", error="No .bak files found to restore")
    return emit(EXIT_PASS, "rollback", data={"slug": args.slug, "restored": restored})


# ---------------------------------------------------------------------------
# Subcommand 10: run-all (Parallel Zero-Token Batch Runner)
# ---------------------------------------------------------------------------

def cmd_run_all(args: argparse.Namespace, workdir: Path) -> int:
    reg_path = workdir / "scrapers" / "registry.json"
    if not reg_path.is_file():
        return emit(EXIT_CONFIG, "run-all", error=f"Registry not found: {reg_path}")
    reg = json.loads(reg_path.read_text(encoding="utf-8"))
    all_slugs = [s["slug"] for s in reg.get("scrapers", [])]
    target_slugs = [s.strip() for s in args.slugs.split(",") if s.strip()] if args.slugs else all_slugs
    if not target_slugs:
        return emit(EXIT_CONFIG, "run-all", error="No scrapers to run")

    def run_one(slug: str) -> dict[str, Any]:
        t0 = time.monotonic()
        bdir = workdir / "scrapers" / slug
        ep = bdir / "extract.py"
        if not ep.is_file():
            return {"slug": slug, "status": "CONFIG_ERROR", "exit_code": EXIT_CONFIG, "written": 0, "duration_sec": 0.0}
        ext = {"csv": "csv", "sqlite": "db", "md": "md"}.get(args.format, "jsonl")
        out_file = workdir / "outputs" / slug / f"data.{ext}"
        cmd = [sys.executable, str(ep), "--out", str(out_file), "--format", args.format]
        if args.format == "md":
            cmd.extend(["--md-style", getattr(args, "md_style", "table")])
        if args.limit > 0:
            cmd.extend(["--limit", str(args.limit)])
        if args.resume:
            cmd.append("--resume")
        if args.track_changes:
            cmd.append("--track-changes")
        if getattr(args, "emit_deltas", False):
            cmd.extend(["--emit-deltas", str(workdir / "outputs" / slug / "deltas.jsonl")])
        if args.use_etag:
            cmd.append("--use-etag")
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=args.timeout, cwd=str(bdir))
            rc = proc.returncode
            written = 0
            if rc == 0 and proc.stdout.strip():
                try:
                    info = json.loads(proc.stdout.strip().splitlines()[-1])
                    written = int(info.get("written", 0))
                except json.JSONDecodeError:
                    pass
        except subprocess.TimeoutExpired:
            rc = EXIT_UNREACHABLE
            written = 0
        return {
            "slug": slug,
            "status": STATUS_MAP.get(rc, "CONFIG_ERROR"),
            "exit_code": rc,
            "written": written,
            "duration_sec": round(time.monotonic() - t0, 3),
        }

    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.parallel)) as pool:
        futs = [pool.submit(run_one, sl) for sl in target_slugs]
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            results.append(res)
            print(json.dumps(res, ensure_ascii=False, separators=(",", ":")))

    # Persist run ledger to outputs/.runs.jsonl
    ledger_path = workdir / "outputs" / ".runs.jsonl"
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    run_ts = utc_now()
    with file_lock(workdir / "outputs" / ".runs.lock"):
        with ledger_path.open("a", encoding="utf-8") as lfh:
            for r in results:
                lfh.write(json.dumps({"timestamp": run_ts, **r}, ensure_ascii=False) + "\n")

    counts = {
        "summary": True,
        "total": len(results),
        "passed": sum(1 for r in results if r["exit_code"] == EXIT_PASS),
        "drifted": sum(1 for r in results if r["exit_code"] == EXIT_DRIFT),
        "blocked": sum(1 for r in results if r["exit_code"] == EXIT_BLOCKED),
        "unreachable": sum(1 for r in results if r["exit_code"] == EXIT_UNREACHABLE),
        "config_error": sum(1 for r in results if r["exit_code"] == EXIT_CONFIG),
    }

    webhook_url = getattr(args, "webhook", "") or ""
    alerts = [r for r in results if r["exit_code"] in (EXIT_DRIFT, EXIT_BLOCKED)]
    if webhook_url and alerts:
        payload = json.dumps({"event": "scraper_forge_alert", "timestamp": run_ts, "counts": counts, "alerts": alerts}).encode("utf-8")
        try:
            req = urllib.request.Request(webhook_url, data=payload, headers={"Content-Type": "application/json", "User-Agent": DEFAULT_UA}, method="POST")
            with urllib.request.urlopen(req, timeout=10):
                counts["webhook_notified"] = True
        except Exception as exc:
            counts["webhook_notified"] = False
            counts["webhook_error"] = str(exc)

    print(json.dumps(counts, ensure_ascii=False, separators=(",", ":")))
    if counts["blocked"] > 0:
        return EXIT_BLOCKED
    if counts["drifted"] > 0:
        return EXIT_DRIFT
    if counts["unreachable"] > 0:
        return EXIT_UNREACHABLE
    if counts["config_error"] > 0:
        return EXIT_CONFIG
    return EXIT_PASS


# ---------------------------------------------------------------------------
# Subcommand 11: package & purge
# ---------------------------------------------------------------------------

def cmd_package(args: argparse.Namespace, workdir: Path) -> int:
    bundle_dir = workdir / "scrapers" / args.slug
    code, lint_data, warnings = lint_bundle(bundle_dir, strict=False)
    if code != EXIT_PASS:
        return emit(code, "package", data={"lint": lint_data}, warnings=warnings, error="Package aborted: lint failed")

    out_zip = Path(args.out) if args.out else (workdir / "exports" / f"{args.slug}-shareable.zip")
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    packaged: list[str] = []
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname in sorted(ALLOWED_BUNDLE_FILES):
            fpath = bundle_dir / fname
            if fpath.is_file():
                zf.write(fpath, arcname=f"{args.slug}/{fname}")
                packaged.append(fname)
    return emit(
        EXIT_PASS,
        "package",
        data={"slug": args.slug, "zip_path": str(out_zip), "files_packaged": packaged},
    )


def cmd_purge(args: argparse.Namespace, workdir: Path) -> int:
    removed: list[str] = []
    slugs = [args.slug] if args.slug else [d.name for d in (workdir / "scrapers").glob("*") if d.is_dir()]
    for slug in slugs:
        bdir = workdir / "scrapers" / slug
        for pattern in (".cache", "*.bak", "*.har", ".env", "cookies.json"):
            for hit in bdir.glob(pattern):
                if hit.is_dir():
                    shutil.rmtree(hit, ignore_errors=True)
                else:
                    hit.unlink(missing_ok=True)
                removed.append(str(hit.relative_to(workdir)))
        odir = workdir / "outputs" / slug
        if odir.is_dir():
            if args.include_outputs:
                shutil.rmtree(odir, ignore_errors=True)
                removed.append(str(odir.relative_to(workdir)))
            else:
                for meta_f in (".baseline.json", ".state.json", ".etag.json"):
                    mf = odir / meta_f
                    if mf.is_file():
                        mf.unlink(missing_ok=True)
                        removed.append(str(mf.relative_to(workdir)))
    return emit(EXIT_PASS, "purge", data={"removed_count": len(removed), "removed": removed})


# ---------------------------------------------------------------------------
# Subcommand 12: export-sources (.guard/sources.jsonl Forge-stack bridge)
# ---------------------------------------------------------------------------

def _read_markdown_records(md_path: Path) -> list[dict[str, Any]]:
    lines = md_path.read_text(encoding="utf-8").splitlines()
    records: list[dict[str, Any]] = []
    headers: list[str] = []
    for line in lines:
        st = line.strip()
        if st.startswith("|") and st.endswith("|"):
            inner = st[1:-1] if not st.endswith("\\|") else st[1:]
            cells = [c.replace("\\|", "|").strip() for c in re.split(r"(?<!\\)\|", inner)]
            if not headers:
                headers = cells
                continue
            if all(re.fullmatch(r":?--+:?", c) for c in cells if c):
                continue
            rec = {headers[i]: (cells[i] if i < len(cells) else "") for i in range(len(headers))}
            records.append(rec)
    if records:
        return records
    # Fallback: parse sections format (## Heading + - **field**: value)
    curr: dict[str, Any] = {}
    for line in lines:
        st = line.strip()
        if st.startswith("## "):
            if curr:
                records.append(curr)
                curr = {}
        elif st.startswith("- **") and "**:" in st:
            k, v = st[4:].split("**:", 1)
            curr[k.strip()] = v.strip().strip("`")
    if curr:
        records.append(curr)
    return records


def cmd_export_sources(args: argparse.Namespace, workdir: Path) -> int:
    if args.input:
        in_path = Path(args.input)
    else:
        out_dir = workdir / "outputs" / args.slug
        in_path = next((out_dir / f"data.{ext}" for ext in ("jsonl", "db", "csv", "md") if (out_dir / f"data.{ext}").is_file()), out_dir / "data.jsonl")
    if not in_path.is_file():
        return emit(EXIT_CONFIG, "export-sources", error=f"Input data file not found: {in_path}")

    records: list[dict[str, Any]] = []
    suf = in_path.suffix.lower()
    if suf == ".csv":
        with in_path.open("r", encoding="utf-8", newline="") as fh:
            records = list(csv.DictReader(fh))
    elif suf in (".db", ".sqlite", ".sqlite3"):
        conn = sqlite3.connect(str(in_path))
        try:
            for (dj,) in conn.execute("SELECT data_json FROM records"):
                if dj:
                    records.append(json.loads(dj))
        except sqlite3.Error as exc:
            return emit(EXIT_CONFIG, "export-sources", error=f"SQLite read error: {exc}")
        finally:
            conn.close()
    elif suf == ".md":
        records = _read_markdown_records(in_path)
    else:
        for line in in_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                records.append(json.loads(line))

    out_path = Path(args.out) if args.out else (workdir / ".guard" / "sources.jsonl")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    now = utc_now()
    exported = 0
    mode = "a" if args.append else "w"
    with out_path.open(mode, encoding="utf-8") as fh:
        for idx, rec in enumerate(records):
            url = str(rec.get(args.url_field, "") or "").strip()
            if not url:
                continue
            entry = {
                "url": url,
                "title": str(rec.get(args.title_field, "") or "").strip(),
                "tier": args.tier,
                "source_slug": args.slug,
                "retrieved_at": now,
                "record_id": str(rec.get("id", idx)),
            }
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            exported += 1
    return emit(EXIT_PASS, "export-sources", data={"slug": args.slug, "out": str(out_path), "exported": exported})


# ---------------------------------------------------------------------------
# CLI Parser
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Subcommand 13: forge (One-Shot Probe -> Scaffold -> Lint -> Self-Test -> Check)
# ---------------------------------------------------------------------------

def cmd_forge(args: argparse.Namespace, workdir: Path) -> int:
    slug = args.slug.strip()
    if not slug_safe(slug):
        return emit(EXIT_CONFIG, "forge", error=f"Invalid slug '{slug}'")

    from_file = Path(args.from_file) if getattr(args, "from_file", "") else None
    headless_used = bool(getattr(args, "headless", False))
    local_snapshot: Path | None = from_file
    if from_file is not None:
        if not from_file.is_file():
            return emit(EXIT_CONFIG, "forge", error=f"Snapshot file not found: {from_file}")
        raw_b = decompress_bytes(from_file.read_bytes(), "")
        suf_f = from_file.suffix.lower()
        ctype_f = "application/json" if suf_f == ".json" else ("application/xml" if suf_f in (".xml", ".rss", ".atom") else "text/html")
        body_f, charset_f = decode_payload(raw_b, ctype_f)
        out = FetchOutcome(
            url=args.url,
            final_url=args.url,
            status=200,
            headers={"content-type": ctype_f},
            body=body_f,
            charset=charset_f,
            raw_bytes=len(raw_b),
            blocked_by=classify_block(200, body_f, args.url, args.url),
        )
    elif headless_used:
        rres = cdp_render_page(
            args.url,
            chrome_bin=getattr(args, "chrome_bin", ""),
            cdp_ws_url=getattr(args, "cdp_ws_url", ""),
            wait_sec=float(getattr(args, "wait_sec", 5.0)),
            wait_selector=getattr(args, "wait_selector", ""),
            click_selector=getattr(args, "click_selector", ""),
            scroll_rounds=int(getattr(args, "scroll_rounds", 0)),
            timeout=float(args.timeout),
        )
        if not rres.get("ok"):
            return emit(rres.get("exit_code", EXIT_UNREACHABLE), "forge", error=rres.get("error", "Headless render failed"))
        local_snapshot = workdir / ".cache" / f"{slug}_headless.html"
        atomic_write_text(local_snapshot, rres["html"])
        final_u = rres["final_url"] or args.url
        body_f = rres["html"]
        out = FetchOutcome(
            url=args.url,
            final_url=final_u,
            status=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=body_f,
            charset="utf-8",
            raw_bytes=len(body_f.encode("utf-8")),
            blocked_by=classify_block(200, body_f, args.url, final_u),
        )
    else:
        out = fetch_http(args.url, timeout=args.timeout)
    if out.unreachable_reason:
        return emit(EXIT_UNREACHABLE, "forge", error=out.unreachable_reason)
    if out.blocked_by:
        return emit(EXIT_BLOCKED, "forge", data={"blocked_by": out.blocked_by}, error=f"Blocked ({out.blocked_by})")

    ctype = out.headers.get("content-type", "").lower()
    stripped = out.body.lstrip()
    target_url = args.url
    source_type = "html"
    items_path = ""
    hydration_key = ""
    records: list[dict[str, Any]] = []
    parsed_json: Any = None
    if "json" in ctype or stripped.startswith(("{", "[")):
        try:
            parsed_json = json.loads(out.body)
        except json.JSONDecodeError:
            parsed_json = None

    if parsed_json is not None:
        source_type = "json"
        items_path, records = infer_data_list(parsed_json)
    elif "xml" in ctype or stripped.startswith(("<?xml", "<rss", "<feed")):
        source_type = "rss"
        records = parse_rss_items(out.body)
    else:
        hydration = extract_hydration_json(out.body)
        for hkey, hobj in hydration.items():
            ipath, recs = infer_data_list(hobj)
            if recs:
                source_type = "hydration"
                hydration_key = hkey
                items_path = ipath
                records = recs
                break
        if not records and local_snapshot is None:
            # Try mining JS endpoints for a live JSON endpoint
            mined = mine_js_endpoints(out.final_url, out.body, timeout=args.timeout)
            for ep in mined[:3]:
                ep_out = fetch_http(ep["endpoint"], timeout=min(args.timeout, 10), retries=0)
                if ep_out.status == 200 and ep_out.body.lstrip().startswith(("{", "[")):
                    try:
                        pj = json.loads(ep_out.body)
                        ip, recs = infer_data_list(pj)
                        if recs:
                            source_type = "json"
                            target_url = ep["endpoint"]
                            items_path = ip
                            records = recs
                            break
                    except json.JSONDecodeError:
                        pass

    dk, _ = infer_dedup_key(records) if records else ("url", 0.0)
    dedup_key = dk or "id"
    sample = records[0] if records else {}
    fields_map: dict[str, str] = {}
    if sample:
        for k in list(sample.keys())[:12]:
            fields_map[k] = k
    else:
        fields_map = {"id": "id", "title": "title", "url": "url"}
        dedup_key = "url"

    req_fields = [dedup_key]
    for cand in ("title", "name", "url", "link"):
        if cand in fields_map and cand not in req_fields:
            if records:
                filled = sum(1 for r in records if not _is_empty_val(r.get(cand)))
                if (filled / len(records)) < 0.90:
                    continue
            req_fields.append(cand)
            if len(req_fields) >= 3:
                break

    # Optional page-2 probe for automatic pagination inference on JSON endpoints
    pagination_cfg: dict[str, Any] = {"type": "none"}
    if local_snapshot is None and source_type == "json" and records and dedup_key in records[0]:
        parts = urllib.parse.urlsplit(target_url)
        qs = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
        qs["page"] = "2"
        p2_url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(qs), parts.fragment))
        p2_out = fetch_http(p2_url, timeout=min(args.timeout, 10), retries=0)
        if p2_out.status == 200 and p2_out.body.lstrip().startswith(("{", "[")):
            try:
                p2_json = json.loads(p2_out.body)
                p2_items = get_by_path(p2_json, items_path, []) if items_path else p2_json
                if isinstance(p2_items, list) and p2_items:
                    k1 = {str(r.get(dedup_key)) for r in records if r.get(dedup_key) is not None}
                    k2 = {str(r.get(dedup_key)) for r in p2_items if isinstance(r, dict) and r.get(dedup_key) is not None}
                    if k2 and len(k1 & k2) == 0:
                        pagination_cfg = {"type": "page", "param": "page", "start": 1, "max_pages": 5}
            except json.JSONDecodeError:
                pass

    dom = urllib.parse.urlsplit(target_url).netloc
    # Reuse scaffold CLI to keep stdout clean and atomic
    sc_cmd = [
        sys.executable, str(Path(__file__).resolve()), "--workspace", str(workdir),
        "scaffold", slug, "--site", dom, "--url", target_url,
        "--tier", "tier1-http", "--source-type", source_type,
        "--dedup-key", dedup_key, "--required-fields", ",".join(req_fields),
        "--items-path", items_path, "--fields-map", json.dumps(fields_map),
        "--pagination", json.dumps(pagination_cfg), "--delay", str(args.delay),
    ]
    if hydration_key:
        sc_cmd.extend(["--hydration-key", hydration_key])
    if args.fallbacks:
        sc_cmd.extend(["--fallbacks", args.fallbacks])
    if args.headers:
        sc_cmd.extend(["--headers", args.headers])
    if args.transforms:
        sc_cmd.extend(["--transforms", args.transforms])
    if args.overwrite:
        sc_cmd.append("--overwrite")
    sc_proc = subprocess.run(sc_cmd, capture_output=True, text=True)
    if sc_proc.returncode != 0:
        return emit(sc_proc.returncode, "forge", error=f"Scaffold failed: {sc_proc.stdout.strip() or sc_proc.stderr.strip()}")

    bundle_dir = workdir / "scrapers" / slug
    lint_rc, lint_data, _ = lint_bundle(bundle_dir, strict=True)
    if lint_rc != 0:
        return emit(EXIT_DRIFT, "forge", data={"lint": lint_data}, error="Lint failed on forged bundle")

    st_cmd = [sys.executable, str(bundle_dir / "extract.py"), "--self-test"]
    if local_snapshot is not None:
        st_cmd.extend(["--from-file", str(local_snapshot.resolve())])
    st_proc = subprocess.run(st_cmd, capture_output=True, text=True, cwd=str(bundle_dir))
    if st_proc.returncode != 0:
        return emit(st_proc.returncode, "forge", error=f"Self-test failed: {st_proc.stderr.strip()}")

    ck_out: dict[str, Any] = {}
    if local_snapshot is None:
        ck_proc = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--workspace", str(workdir), "check", slug, "--limit", str(args.limit)],
            capture_output=True,
            text=True,
        )
        ck_out = json.loads(ck_proc.stdout.strip().splitlines()[-1]) if ck_proc.stdout.strip() else {}
        if ck_proc.returncode != 0:
            return emit(ck_proc.returncode, "forge", data={"check": ck_out}, error="Baseline check failed")

    default_b_action = "headless_skipped" if headless_used else ("offline_skipped" if from_file is not None else "created")
    return emit(
        EXIT_PASS,
        "forge",
        data={
            "slug": slug,
            "forged": True,
            "headless_rendered": headless_used,
            "target_url": target_url,
            "source_type": source_type,
            "items_path": items_path,
            "dedup_key": dedup_key,
            "pagination": pagination_cfg,
            "bundle_dir": str(bundle_dir.relative_to(workdir)),
            "baseline_action": ck_out.get("data", {}).get("baseline_action", default_b_action),
            "item_count": ck_out.get("data", {}).get("item_count", len(records)),
        },
    )


# ---------------------------------------------------------------------------
# Subcommand 14: repair (Closed-Loop Auto-Patch + Verify + Auto-Rollback)
# ---------------------------------------------------------------------------

def cmd_repair(args: argparse.Namespace, workdir: Path) -> int:
    bundle_dir = workdir / "scrapers" / args.slug
    extract_py = bundle_dir / "extract.py"
    schema_path = bundle_dir / "schema.json"
    if not extract_py.is_file() or not schema_path.is_file():
        return emit(EXIT_CONFIG, "repair", error=f"Missing extract.py or schema.json in {bundle_dir}")

    # Backup first
    for fname in ("extract.py", "schema.json"):
        src_f = bundle_dir / fname
        if src_f.is_file():
            shutil.copy2(src_f, bundle_dir / f"{fname}.bak")

    def _restore_baks() -> list[str]:
        restored: list[str] = []
        for fname in ("extract.py", "schema.json"):
            bak = bundle_dir / f"{fname}.bak"
            if bak.is_file():
                shutil.copy2(bak, bundle_dir / fname)
                restored.append(fname)
        return restored

    cache_dir = bundle_dir / ".cache"
    if cache_dir.exists():
        shutil.rmtree(cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)

    subprocess.run(
        [sys.executable, str(extract_py), "--self-test", "--save-cache", str(cache_dir)],
        capture_output=True,
        text=True,
        timeout=args.timeout,
        cwd=str(bundle_dir),
    )

    schema_obj = json.loads(schema_path.read_text(encoding="utf-8"))
    base_path = workdir / "outputs" / args.slug / ".baseline.json"
    base_fields = json.loads(base_path.read_text(encoding="utf-8")).get("fields", {}) if base_path.is_file() else {}
    suggestions: list[dict[str, Any]] = []
    cached_files = sorted(cache_dir.glob("*.txt"))
    if cached_files and base_fields:
        try:
            parsed = json.loads(cached_files[0].read_text(encoding="utf-8", errors="replace"))
            _, recs = infer_data_list(parsed)
            suggestions = suggest_schema_renames(base_fields, recs, schema_obj.get("fields"))
        except json.JSONDecodeError:
            pass

    eligible = [s for s in suggestions if float(s.get("confidence", 0.0)) >= float(args.min_confidence)]
    if not args.apply:
        return emit(
            EXIT_PASS if eligible else EXIT_DRIFT,
            "repair",
            data={"slug": args.slug, "applied": False, "suggested_schema_patch": suggestions, "eligible_count": len(eligible)},
            error=("No high-confidence rename patch found" if not eligible else None),
        )

    if not eligible:
        return emit(EXIT_DRIFT, "repair", data={"slug": args.slug, "applied": False, "suggested_schema_patch": suggestions}, error="No high-confidence rename patch to apply")

    fields_map = dict(schema_obj.get("fields") or {})
    applied_patches: list[dict[str, Any]] = []
    for s in eligible:
        fields_map[s["field"]] = s["suggested_path"]
        applied_patches.append(s)
    schema_obj["fields"] = fields_map
    atomic_write_json(schema_path, schema_obj)

    # Verify offline from cache first, then live --self-test, then check
    off_p = subprocess.run([sys.executable, str(extract_py), "--self-test", "--from-cache", str(cache_dir)], capture_output=True, text=True, cwd=str(bundle_dir))
    if off_p.returncode != 0:
        restored = _restore_baks()
        return emit(EXIT_DRIFT, "repair", data={"slug": args.slug, "applied": False, "rolled_back": True, "restored": restored}, error=f"Offline verification failed: {off_p.stderr.strip()}")

    live_p = subprocess.run([sys.executable, str(extract_py), "--self-test"], capture_output=True, text=True, cwd=str(bundle_dir))
    if live_p.returncode != 0:
        restored = _restore_baks()
        return emit(EXIT_DRIFT, "repair", data={"slug": args.slug, "applied": False, "rolled_back": True, "restored": restored}, error=f"Live self-test failed: {live_p.stderr.strip()}")

    ck_cmd = [sys.executable, str(Path(__file__).resolve()), "--workspace", str(workdir), "check", args.slug, "--limit", str(args.limit)]
    if args.accept_if_clean:
        ck_cmd.append("--accept-baseline")
    ck_p = subprocess.run(ck_cmd, capture_output=True, text=True)
    if ck_p.returncode != 0:
        restored = _restore_baks()
        return emit(EXIT_DRIFT, "repair", data={"slug": args.slug, "applied": False, "rolled_back": True, "restored": restored}, error=f"Baseline check failed after patch: {ck_p.stdout.strip()}")

    return emit(
        EXIT_PASS,
        "repair",
        data={
            "slug": args.slug,
            "applied": True,
            "rolled_back": False,
            "applied_patches": applied_patches,
            "verified": True,
        },
    )


# ---------------------------------------------------------------------------
# Subcommand 15: health (Fleet Observability from outputs/.runs.jsonl)
# ---------------------------------------------------------------------------

def cmd_health(args: argparse.Namespace, workdir: Path) -> int:
    reg_path = workdir / "scrapers" / "registry.json"
    reg = json.loads(reg_path.read_text(encoding="utf-8")) if reg_path.is_file() else {"scrapers": []}
    slugs = [args.slug] if args.slug else [s["slug"] for s in reg.get("scrapers", [])]

    ledger_path = workdir / "outputs" / ".runs.jsonl"
    runs_by_slug: dict[str, list[dict[str, Any]]] = {sl: [] for sl in slugs}
    if ledger_path.is_file():
        for ln in ledger_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not ln.strip():
                continue
            try:
                row = json.loads(ln)
            except json.JSONDecodeError:
                continue
            sl = row.get("slug", "")
            if sl in runs_by_slug:
                runs_by_slug[sl].append(row)

    sites: list[dict[str, Any]] = []
    any_unhealthy = False
    for sl in slugs:
        hist = runs_by_slug.get(sl, [])
        total = len(hist)
        passed = sum(1 for r in hist if r.get("exit_code") == EXIT_PASS)
        streak = 0
        for r in reversed(hist):
            if r.get("exit_code") == EXIT_PASS:
                break
            streak += 1
        last = hist[-1] if hist else {}
        if last and last.get("exit_code") != EXIT_PASS:
            any_unhealthy = True
        base_p = workdir / "outputs" / sl / ".baseline.json"
        base_items = json.loads(base_p.read_text(encoding="utf-8")).get("item_count") if base_p.is_file() else None
        sites.append({
            "slug": sl,
            "total_runs": total,
            "pass_rate": round(passed / total, 3) if total else None,
            "consecutive_failures": streak,
            "last_status": last.get("status", "NEVER_RUN"),
            "last_run_at": last.get("timestamp"),
            "last_written": last.get("written", 0),
            "baseline_items": base_items,
        })

    return emit(
        EXIT_DRIFT if any_unhealthy else EXIT_PASS,
        "health",
        data={"total_sites": len(sites), "unhealthy": sum(1 for s in sites if s["consecutive_failures"] > 0), "sites": sites},
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=f"scraper-forge v{ENGINE_VERSION} zero-dependency stdlib CLI")
    p.add_argument("--workspace", default=".", help="Workspace root containing scrapers/, outputs/, exports/")
    p.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("probe", help="Automated Tier 0/1 URL discovery ladder")
    sp.add_argument("url")
    sp.add_argument("--method", default="GET")
    sp.add_argument("--body", default=None)
    sp.add_argument("--header", action="append", default=[])
    sp.add_argument("--mine-js", action="store_true", help="Mine same-origin JS chunks for hidden /api/ & GraphQL endpoints")
    sp.add_argument("--sitemap", action="store_true", help="Parse robots.txt Sitemap URLs / sitemap.xml")
    sp.add_argument("--save-cache", default="")
    sp.add_argument("--from-cache", default="")
    sp.add_argument("--from-file", default="", help="Analyze a local HTML/JSON/XML snapshot offline with zero network calls")
    sp.add_argument("--headless", action="store_true", help="Render JS/SPA page via zero-pip stdlib CDP headless browser before probing")
    sp.add_argument("--wait-sec", type=float, default=5.0, help="Seconds to wait when --headless is enabled")
    sp.add_argument("--wait-selector", default="", help="CSS selector to wait for when --headless is enabled")
    sp.add_argument("--click-selector", default="", help="Optional CSS selector to click when --headless is enabled")
    sp.add_argument("--scroll-rounds", type=int, default=0, help="Scroll rounds when --headless is enabled")
    sp.add_argument("--chrome-bin", default="", help="Explicit Chrome/Chromium/Edge binary path for --headless")
    sp.add_argument("--cdp-ws-url", default="", help="Attach directly to an existing CDP WebSocket URL for --headless")
    sp.add_argument("--max-html-chars", type=int, default=8000)
    sp.add_argument("--timeout", type=int, default=20)
    sp.add_argument("--ua", default="")

    sp = sub.add_parser("ingest-har", help="Reduce HAR traffic to schema & redact secrets pre-LLM")
    sp.add_argument("har_path")
    sp.add_argument("--allowed-origins", default="")
    sp.add_argument("--max-endpoints", type=int, default=30)
    sp.add_argument("--out", default="")

    sp = sub.add_parser("replay", help="Test live Tier 1 GET/POST + CookieJar replay and minimize headers")
    sp.add_argument("url")
    sp.add_argument("--method", default="GET")
    sp.add_argument("--body", default=None)
    sp.add_argument("--header", action="append", default=[])
    sp.add_argument("--seed-url", default="")
    sp.add_argument("--cookies-file", default="", help="Load CDP cookies JSON (from render --cookies-out) into CookieJar")
    sp.add_argument("--minimize-headers", action="store_true")
    sp.add_argument("--timeout", type=int, default=20)

    sp = sub.add_parser("capture", help="Optional Tier 2 headless Chrome CDP XHR capture (with getResponseBody + scroll)")
    sp.add_argument("url")
    sp.add_argument("--out", default="")
    sp.add_argument("--wait-sec", type=float, default=5.0)
    sp.add_argument("--scroll-rounds", type=int, default=0, help="Incremental scroll-to-bottom rounds for infinite-scroll SPAs")
    sp.add_argument("--wait-selector", default="", help="Optional CSS selector to poll during capture")
    sp.add_argument("--click-selector", default="", help="Optional CSS selector to click during capture")
    sp.add_argument("--cookies-out", default="", help="Optional path to save browser cookies JSON")
    sp.add_argument("--timeout", type=int, default=20)
    sp.add_argument("--chrome-bin", default="")
    sp.add_argument("--cdp-ws-url", default="", help="Attach directly to an existing CDP WebSocket URL")

    sp = sub.add_parser("render", help="Zero-pip stdlib CDP headless browser render (DOM + optional HAR & cookies)")
    sp.add_argument("url")
    sp.add_argument("--out", default="", help="Output path for rendered HTML (default: .cache/rendered.html)")
    sp.add_argument("--har-out", default="", help="Optional path to save captured XHR/JSON HAR alongside rendered DOM")
    sp.add_argument("--cookies-out", default="", help="Optional path to save browser cookies JSON for Tier 1 downgrade")
    sp.add_argument("--wait-sec", type=float, default=5.0)
    sp.add_argument("--wait-selector", default="", help="CSS selector to wait for before snapshot")
    sp.add_argument("--click-selector", default="", help="Optional CSS selector to click (e.g. Load More / Accept)")
    sp.add_argument("--scroll-rounds", type=int, default=0, help="Incremental scroll-to-bottom rounds")
    sp.add_argument("--header", action="append", default=[])
    sp.add_argument("--ua", default="")
    sp.add_argument("--timeout", type=int, default=25)
    sp.add_argument("--chrome-bin", default="")
    sp.add_argument("--cdp-ws-url", default="", help="Attach directly to an existing CDP WebSocket URL")

    sp = sub.add_parser("scaffold", help="Generate declarative standalone zero-dependency bundle & upsert registry")
    sp.add_argument("slug")
    sp.add_argument("--site", required=True)
    sp.add_argument("--url", required=True)
    sp.add_argument("--tier", choices=["tier1-http", "tier2-browser"], default="tier1-http")
    sp.add_argument("--dedup-key", default="id")
    sp.add_argument("--required-fields", default="id,title,url")
    sp.add_argument("--source-type", choices=["json", "hydration", "html", "rss"], default="json")
    sp.add_argument("--items-path", default="")
    sp.add_argument("--hydration-key", default="")
    sp.add_argument("--fields-map", default="")
    sp.add_argument("--pagination", default="", help='Optional pagination JSON e.g. {"type":"page","param":"page","start":0}')
    sp.add_argument("--fallbacks", default="", help='Optional field_fallbacks JSON e.g. {"url":"https://e/item?id={id}"}')
    sp.add_argument("--headers", default="", help='Optional headers JSON (supports ${ENV_VAR})')
    sp.add_argument("--transforms", default="", help='Optional field transforms JSON e.g. {"price":["strip_html","to_float"]}')
    sp.add_argument("--detail", default="", help="Optional 2-stage detail fan-out JSON")
    sp.add_argument("--auth-env-vars", default="")
    sp.add_argument("--delay", type=float, default=1.5)
    sp.add_argument("--overwrite", action="store_true")

    sp = sub.add_parser("check", help="Run stateful baseline-diff drift check on a bundle")
    sp.add_argument("slug")
    sp.add_argument("--limit", type=int, default=20)
    sp.add_argument("--timeout", type=int, default=120)
    sp.add_argument("--accept-baseline", action="store_true")
    sp.add_argument("--args", default="")

    sp = sub.add_parser("verify-pagination", help="Verify multi-page pagination & disjointness")
    sp.add_argument("slug")
    sp.add_argument("--min-pages", type=int, default=2)
    sp.add_argument("--page-size", type=int, default=10)
    sp.add_argument("--site-total", type=int, default=None)
    sp.add_argument("--allow-single-page", action="store_true")
    sp.add_argument("--timeout", type=int, default=120)

    sp = sub.add_parser("lint", help="AST stdlib-only & pre-share hygiene linter")
    sp.add_argument("slug")
    sp.add_argument("--strict", action="store_true")

    sp = sub.add_parser("repair-prep", help="Backup bundle, cache live probe, diff keys & suggest schema.json rename patches")
    sp.add_argument("slug")
    sp.add_argument("--cache-dir", default="")
    sp.add_argument("--timeout", type=int, default=60)

    sp = sub.add_parser("rollback", help="Restore .bak backups and clear temporary cache")
    sp.add_argument("slug")

    sp = sub.add_parser("run-all", help="Zero-token parallel batch runner across registry.json")
    sp.add_argument("--slugs", default="")
    sp.add_argument("--parallel", type=int, default=4)
    sp.add_argument("--format", choices=["jsonl", "csv", "sqlite", "md"], default="jsonl")
    sp.add_argument("--md-style", choices=["table", "sections"], default="table", help="Markdown layout when --format md")
    sp.add_argument("--limit", type=int, default=0)
    sp.add_argument("--resume", action="store_true")
    sp.add_argument("--track-changes", action="store_true")
    sp.add_argument("--emit-deltas", action="store_true")
    sp.add_argument("--use-etag", action="store_true")
    sp.add_argument("--webhook", default="", help="Optional webhook URL to POST alerts on DRIFT/BLOCKED")
    sp.add_argument("--timeout", type=int, default=180)

    sp = sub.add_parser("package", help="Lint-gated clean allowlist zip exporter")
    sp.add_argument("slug")
    sp.add_argument("--out", default="")

    sp = sub.add_parser("purge", help="Scrub .cache, .bak, .baseline.json, .state.json, .etag.json, and raw HARs")
    sp.add_argument("slug", nargs="?", default="")
    sp.add_argument("--include-outputs", action="store_true")

    sp = sub.add_parser("export-sources", help="Export scraped records to .guard/sources.jsonl")
    sp.add_argument("slug")
    sp.add_argument("--in", dest="input", default="")
    sp.add_argument("--out", default="")
    sp.add_argument("--tier", choices=["T1", "T2", "T3", "T4"], default="T1")
    sp.add_argument("--url-field", default="url")
    sp.add_argument("--title-field", default="title")
    sp.add_argument("--append", action="store_true")


    sp = sub.add_parser("forge", help="One-shot probe -> scaffold -> lint -> self-test -> check")
    sp.add_argument("url")
    sp.add_argument("slug")
    sp.add_argument("--limit", type=int, default=10)
    sp.add_argument("--delay", type=float, default=1.0)
    sp.add_argument("--fallbacks", default="")
    sp.add_argument("--headers", default="")
    sp.add_argument("--transforms", default="")
    sp.add_argument("--timeout", type=int, default=20)
    sp.add_argument("--from-file", default="", help="Forge offline from a local HTML/JSON/XML snapshot with zero network calls")
    sp.add_argument("--headless", action="store_true", help="Render JS/SPA page via zero-pip stdlib CDP headless browser before forging")
    sp.add_argument("--wait-sec", type=float, default=5.0)
    sp.add_argument("--wait-selector", default="")
    sp.add_argument("--click-selector", default="")
    sp.add_argument("--scroll-rounds", type=int, default=0)
    sp.add_argument("--chrome-bin", default="")
    sp.add_argument("--cdp-ws-url", default="")
    sp.add_argument("--overwrite", action="store_true")

    sp = sub.add_parser("repair", help="Closed-loop auto-patch schema.json renames + verify + auto-rollback")
    sp.add_argument("slug")
    sp.add_argument("--apply", action="store_true")
    sp.add_argument("--min-confidence", type=float, default=0.70)
    sp.add_argument("--accept-if-clean", action="store_true")
    sp.add_argument("--limit", type=int, default=10)
    sp.add_argument("--timeout", type=int, default=60)

    sp = sub.add_parser("health", help="Fleet observability report from outputs/.runs.jsonl")
    sp.add_argument("--slug", default="")

    return p


def main() -> int:
    global PRETTY_OUTPUT
    parser = build_parser()
    args = parser.parse_args()
    PRETTY_OUTPUT = bool(args.pretty)
    workdir = Path(args.workspace).resolve()
    handlers = {
        "probe": cmd_probe,
        "ingest-har": cmd_ingest_har,
        "replay": cmd_replay,
        "capture": cmd_capture,
        "render": cmd_render,
        "scaffold": cmd_scaffold,
        "check": cmd_check,
        "verify-pagination": cmd_verify_pagination,
        "lint": cmd_lint,
        "repair-prep": cmd_repair_prep,
        "rollback": cmd_rollback,
        "run-all": cmd_run_all,
        "package": cmd_package,
        "purge": cmd_purge,
        "export-sources": cmd_export_sources,
        "forge": cmd_forge,
        "repair": cmd_repair,
        "health": cmd_health,
    }
    return handlers[args.command](args, workdir)


if __name__ == "__main__":
    sys.exit(main())
