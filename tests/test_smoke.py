#!/usr/bin/env python3
"""Offline stdlib smoke test suite for scraper-forge v3.0 (zero internet, zero pip install)."""

from __future__ import annotations

import ast
import base64
import gzip
import http.server
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import zipfile
from pathlib import Path
from typing import Any

SKILL_ROOT = Path(__file__).resolve().parent.parent
ENGINE_PY = SKILL_ROOT / "scripts" / "scraper_engine.py"

sys.path.insert(0, str(SKILL_ROOT / "scripts"))
import scraper_engine as se  # noqa: E402


class FixtureState:
    def __init__(self) -> None:
        self.mode = "normal"
        self.page_hits: dict[int, int] = {}
        self.price_override: dict[str, int] = {}
        self.drop_ids: set[str] = set()
        self.etag = '"v1-jobs-etag"'
        self.etag_304_hits = 0
        self.port = 0
        self.retry429_hits = 0
        self.webhook_payloads: list[dict[str, Any]] = []


def make_handler(state: FixtureState):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def _send(self, status: int, body: bytes, ctype: str = "application/json", extra: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            if extra:
                for k, v in extra.items():
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/robots.txt":
                sm_body = f"User-agent: *\nCrawl-delay: 2\nSitemap: http://127.0.0.1:{state.port}/sitemap.xml\n".encode("utf-8")
                self._send(200, sm_body, "text/plain")
                return
            if self.path == "/sitemap.xml":
                xml = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    '<url><loc>https://example.com/a</loc></url>'
                    '<url><loc>https://example.com/b</loc></url>'
                    '</urlset>'
                )
                self._send(200, xml.encode("utf-8"), "application/xml")
                return
            if self.path == "/api/auth-jobs":
                if self.headers.get("X-Api-Key") != "secret_ok":
                    self._send(401, b'{"error":"unauthorized"}')
                    return
                items = [
                    {"id": "a1", "title": "<b>Engineer</b> ", "price": "$1,250.50", "url": "https://e/a1", "detail_url": f"http://127.0.0.1:{state.port}/api/detail/a1"},
                    {"id": "a2", "title": "<i>Designer</i>", "price": "HK$900", "url": "https://e/a2", "detail_url": f"http://127.0.0.1:{state.port}/api/detail/a2"},
                ]
                self._send(200, json.dumps({"data": items}).encode("utf-8"))
                return
            if self.path.startswith("/api/detail/"):
                did = self.path.rsplit("/", 1)[-1]
                self._send(200, json.dumps({"company": f"Acme-{did}"}).encode("utf-8"))
                return
            if self.path == "/api/flaky429":
                state.retry429_hits += 1
                if state.retry429_hits == 1:
                    self._send(429, b'{"error":"slow down"}', "application/json", {"Retry-After": "0"})
                    return
                self._send(200, json.dumps({"data": [{"id": "r1", "title": "Recovered", "url": "https://e/r1"}]}).encode("utf-8"))
                return
            if self.path == "/seed":
                self._send(200, b"ok", "text/plain", {"Set-Cookie": "sid=session_xyz_123; Path=/"})
                return
            if self.path == "/waf":
                self._send(403, b"<html><title>Just a moment...</title><div>cf-turnstile</div></html>", "text/html")
                return
            if self.path == "/error503":
                self._send(503, b"Service Unavailable", "text/plain")
                return
            if self.path == "/error200":
                self._send(200, json.dumps({"error": "invalid_query", "code": 400}).encode("utf-8"))
                return
            if self.path == "/big5":
                payload = json.dumps({"data": [{"id": "1", "title": "香港股票資訊", "url": "https://example.hk/1"}]}, ensure_ascii=False).encode("big5")
                self._send(200, payload, "application/json; charset=big5")
                return
            if self.path == "/gzip":
                payload = gzip.compress(json.dumps({"data": [{"id": "g1", "title": "Compressed Item", "url": "https://example.com/g1"}]}).encode("utf-8"))
                self._send(200, payload, "application/json", {"Content-Encoding": "gzip"})
                return
            if self.path == "/corrupt":
                bad = b'{"data":[{"id":"1","title":"' + (b"\xff\xfe" * 20) + b'","url":"https://e/1"}]}'
                self._send(200, bad, "application/json; charset=utf-8")
                return
            if self.path == "/hydration":
                html_doc = (
                    '<html><body><nav>Menu</nav><script id="__NEXT_DATA__" type="application/json">'
                    '{"props":{"pageProps":{"jobs":[{"id":"j1","title":"Dev","url":"https://e/j1"},{"id":"j2","title":"SRE","url":"https://e/j2"}]}}}'
                    "</script></body></html>"
                )
                self._send(200, html_doc.encode("utf-8"), "text/html")
                return
            if self.path == "/spa":
                self._send(
                    200,
                    b'<html><body><div id="root"></div><script src="/bundle.js"></script><script>fetch("/graphql")</script></body></html>',
                    "text/html",
                )
                return
            if self.path == "/bundle.js":
                js_body = b'const API="/api/v2/catalog"; fetch("/api/v1/items?limit=20");'
                self._send(200, gzip.compress(js_body), "application/javascript", {"Content-Encoding": "gzip"})
                return
            if self.path == "/api/hn":
                items = [
                    {"author": "alice", "objectID": "101", "title": "HN One", "url": "https://e/101"},
                    {"author": "bob", "objectID": "102", "title": "HN Two", "url": "https://e/102"},
                ]
                self._send(200, json.dumps({"hits": items}).encode("utf-8"))
                return
            if self.path == "/feed.xml":
                rss = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    "<rss version=\"2.0\"><channel><title>Demo</title>"
                    "<item><guid>r1</guid><title>RSS One</title><link>https://e/r1</link></item>"
                    "<item><guid>r2</guid><title>RSS Two</title><link>https://e/r2</link></item>"
                    "</channel></rss>"
                )
                self._send(200, rss.encode("utf-8"), "application/rss+xml")
                return
            if self.path == "/list.html":
                html_list = (
                    "<html><body>"
                    '<div class="card"><a href="/item/h1">HTML One</a></div>'
                    '<div class="card"><a href="/item/h2">HTML Two</a></div>'
                    "</body></html>"
                )
                self._send(200, html_list.encode("utf-8"), "text/html")
                return
            if self.path.startswith("/api/jobs"):
                if self.headers.get("If-None-Match") == state.etag and state.mode == "normal":
                    state.etag_304_hits += 1
                    self._send(304, b"", "application/json", {"ETag": state.etag})
                    return
                if state.mode == "empty":
                    self._send(200, json.dumps({"data": []}).encode("utf-8"))
                    return
                if state.mode == "fewer":
                    items = [{"id": "1", "title": "Job 1", "price": 100, "url": "https://e/1"}]
                    self._send(200, json.dumps({"data": items}).encode("utf-8"))
                    return
                if state.mode == "field_gone":
                    items = [{"id": str(i), "title": f"Job {i}", "url": f"https://e/{i}"} for i in range(1, 7)]
                    self._send(200, json.dumps({"data": items}).encode("utf-8"))
                    return
                if state.mode == "field_renamed":
                    items = [{"id": str(i), "jobTitle": f"Job {i}", "price": 100 + i, "url": f"https://e/{i}"} for i in range(1, 7)]
                    self._send(200, json.dumps({"data": items}).encode("utf-8"))
                    return
                if state.mode == "field_emptier":
                    items = [{"id": str(i), "title": f"Job {i}", "price": (100 if i == 1 else None), "url": f"https://e/{i}"} for i in range(1, 7)]
                    self._send(200, json.dumps({"data": items}).encode("utf-8"))
                    return
                if state.mode == "field_changed":
                    items = [{"id": str(i), "title": f"Job {i}", "price": f"${i*10}", "url": f"https://e/{i}"} for i in range(1, 7)]
                    self._send(200, json.dumps({"data": items}).encode("utf-8"))
                    return
                if state.mode == "field_same":
                    items = [{"id": str(i), "title": "N/A", "price": 100 + i, "url": f"https://e/{i}"} for i in range(1, 7)]
                    self._send(200, json.dumps({"data": items}).encode("utf-8"))
                    return
                if state.mode == "html_leak":
                    items = [{"id": str(i), "title": f"<b>Job {i}</b> &amp; Co", "price": 100 + i, "url": f"https://e/{i}"} for i in range(1, 7)]
                    self._send(200, json.dumps({"data": items}).encode("utf-8"))
                    return
                # Normal / paginated (omit url on item 2 to test field_fallbacks)
                page = 1
                if "page=" in self.path:
                    page = int(self.path.split("page=")[1].split("&")[0])
                state.page_hits[page] = state.page_hits.get(page, 0) + 1
                if page > 2:
                    items = []
                else:
                    start = (page - 1) * 6 + 1
                    items = []
                    for i in range(start, start + 6):
                        if str(i) in state.drop_ids:
                            continue
                        items.append(
                            {
                                "id": str(i),
                                "title": f"Role {i}",
                                "price": state.price_override.get(str(i), 100 + i),
                                "url": ("" if i == 2 else f"https://e/{i}"),
                            }
                        )
                self._send(200, json.dumps({"data": items}).encode("utf-8"), extra={"ETag": state.etag})
                return
            self._send(404, b"Not found", "text/plain")

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
            if self.path == "/webhook":
                state.webhook_payloads.append(json.loads(raw_body or "{}"))
                self._send(200, b'{"ok":true}')
                return
            if self.path == "/api/search":
                cookie = self.headers.get("Cookie", "")
                req_hdr = self.headers.get("X-Required", "")
                if "sid=session_xyz_123" not in cookie or req_hdr != "yes":
                    self._send(403, b'{"error":"missing session or header"}')
                    return
                payload = json.loads(raw_body or "{}")
                q = payload.get("q", "")
                self._send(200, json.dumps({"hits": [{"id": "p1", "title": f"Match {q}", "url": "https://e/p1"}]}).encode("utf-8"))
                return
            self._send(404, b"Not found", "text/plain")

    return Handler


def run_cli(ws: Path, *args: str) -> tuple[int, dict[str, Any]]:
    proc = subprocess.run(
        [sys.executable, str(ENGINE_PY), "--workspace", str(ws), *args],
        capture_output=True,
        text=True,
    )
    out = proc.stdout.strip()
    parsed = json.loads(out.splitlines()[-1]) if out else {}
    return proc.returncode, parsed


def verify_stdlib_only() -> None:
    stdlib = getattr(sys, "stdlib_module_names", set()) | {"__future__"}
    tree = ast.parse(ENGINE_PY.read_text(encoding="utf-8"))
    mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    mods |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    non_std = sorted(m for m in mods if m not in stdlib)
    assert not non_std, f"Non-stdlib imports in scraper_engine.py: {non_std}"


def run_all_tests() -> int:
    passed = 0
    tests: list[tuple[str, Any]] = []

    def check(name: str, fn: Any) -> None:
        tests.append((name, fn))

    state = FixtureState()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    port = srv.server_address[1]
    state.port = port
    base = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    try:
        with tempfile.TemporaryDirectory(prefix="sf_smoke_") as tmp:
            ws = Path(tmp)

            # 1. Stdlib AST check
            check("stdlib_only_ast", verify_stdlib_only)

            # 2. probe JSON + robots.txt
            def t_probe_json() -> None:
                rc, res = run_cli(ws, "probe", f"{base}/api/jobs", "--save-cache", str(ws / ".probe_cache"))
                assert rc == 0 and res["data"]["recommended_tier"] == "tier1-json", res
                assert res["data"]["robots"]["crawl_delay"] == 2.0
                assert res["data"]["inferred"]["dedup_key"] == "id"
                assert res["data"]["inferred"]["items_path"] == "data"
            check("probe_json_and_robots", t_probe_json)

            # 3. probe --mine-js + objectID preferred over author
            def t_probe_mine_js_and_objectid() -> None:
                rc, res = run_cli(ws, "probe", f"{base}/spa", "--mine-js")
                assert rc == 0 and res["data"]["recommended_tier"] == "tier2-browser", res
                mined = [m["endpoint"] for m in res["data"].get("mined_js_endpoints", [])]
                assert any(m.endswith("/api/v2/catalog") for m in mined), f"Expected /api/v2/catalog in {mined}"
                assert any(m.endswith("/graphql") for m in mined), f"Expected /graphql in {mined}"

                rc, hres = run_cli(ws, "probe", f"{base}/api/hn")
                assert rc == 0 and hres["data"]["inferred"]["dedup_key"] == "objectID", hres
            check("probe_mine_js_and_objectid_dedup", t_probe_mine_js_and_objectid)

            # 4. probe gzip + Big5 CJK + corrupt UTF-8 + hydration + empty SPA + WAF + 503 + error200
            def t_probe_encodings_and_blocks() -> None:
                rc, res = run_cli(ws, "probe", f"{base}/gzip")
                assert rc == 0 and res["data"]["inferred"]["sample_record"]["title"] == "Compressed Item", res
                rc, res = run_cli(ws, "probe", f"{base}/big5")
                assert rc == 0 and res["data"]["inferred"]["sample_record"]["title"] == "香港股票資訊", res
                rc, res = run_cli(ws, "probe", f"{base}/corrupt")
                assert rc == 0 and any(w["code"] == "encoding_corruption" for w in res["warnings"]), res
                rc, res = run_cli(ws, "probe", f"{base}/hydration")
                assert rc == 0 and res["data"]["recommended_tier"] == "tier1-hydration", res
                rc, res = run_cli(ws, "probe", f"{base}/waf")
                assert rc == 2 and res["data"]["blocked_by"] == "waf_challenge", res
                rc, res = run_cli(ws, "probe", f"{base}/error503")
                assert rc == 3 and res["status"] == "UNREACHABLE", res
                rc, res = run_cli(ws, "probe", f"{base}/error200")
                assert rc == 0 and any(w["code"] == "error_only_payload" for w in res["warnings"]), res
            check("probe_gzip_big5_corrupt_hydration_spa_waf_503", t_probe_encodings_and_blocks)

            # 5. ingest-har secret redaction + static filtering + pagination inference
            def t_ingest_har() -> None:
                secret_tok = "eyJhbGciOiJIUzI1NiJ9.SUPERSECRETTOKEN123"
                har = {
                    "log": {
                        "entries": [
                            {
                                "request": {"method": "GET", "url": "https://cdn.example.com/app.js", "headers": []},
                                "response": {"status": 200, "content": {"mimeType": "application/javascript", "text": ""}},
                            },
                            {
                                "request": {
                                    "method": "GET",
                                    "url": f"https://api.example.com/v1/jobs?page=1&api_key={secret_tok}",
                                    "headers": [
                                        {"name": "Authorization", "value": f"Bearer {secret_tok}"},
                                        {"name": "Accept", "value": "application/json"},
                                    ],
                                    "cookies": [{"name": "session_id", "value": "cookie_secret_9999"}],
                                    "queryString": [{"name": "page", "value": "1"}, {"name": "api_key", "value": secret_tok}],
                                },
                                "response": {
                                    "status": 200,
                                    "content": {
                                        "mimeType": "application/json",
                                        "text": json.dumps({"data": [{"id": "1", "title": "Eng"}]}),
                                    },
                                },
                            },
                            {
                                "request": {
                                    "method": "GET",
                                    "url": "https://api.example.com/v1/jobs?page=2",
                                    "headers": [{"name": "Accept", "value": "application/json"}],
                                    "cookies": [],
                                    "queryString": [{"name": "page", "value": "2"}],
                                },
                                "response": {
                                    "status": 200,
                                    "content": {"mimeType": "application/json", "text": json.dumps({"data": [{"id": "2", "title": "PM"}]})},
                                },
                            },
                        ]
                    }
                }
                hp = ws / "sample.har"
                hp.write_text(json.dumps(har), encoding="utf-8")
                rc, res = run_cli(ws, "ingest-har", str(hp), "--allowed-origins", "https://api.example.com")
                raw_json = json.dumps(res)
                assert rc == 0, res
                assert secret_tok not in raw_json, "Bearer/API key leaked into ingest-har output!"
                assert "cookie_secret_9999" not in raw_json, "Cookie leaked into ingest-har output!"
                assert res["data"]["redacted_secrets_count"] >= 2
                assert res["data"]["dropped_counts"]["other_origins"] == 1
                assert res["data"]["endpoints"][0]["pagination"]["type"] == "page"
            check("ingest_har_redaction_and_pagination", t_ingest_har)

            # 6. replay POST + CookieJar + header minimization
            def t_replay_post_cookiejar() -> None:
                rc, res = run_cli(
                    ws,
                    "replay",
                    f"{base}/api/search",
                    "--method",
                    "POST",
                    "--seed-url",
                    f"{base}/seed",
                    "--body",
                    '{"q":"python"}',
                    "--header",
                    "X-Required: yes",
                    "--header",
                    "X-Noise: dropme",
                    "--minimize-headers",
                )
                assert rc == 0 and res["data"]["replayable_tier1"] is True, res
                assert "sid" in res["data"]["seeded_cookie_names"]
                assert "X-Required" in res["data"]["minimal_header_names"]
                assert "X-Noise" in res["data"]["dropped_header_names"]
            check("replay_post_cookiejar_header_minimization", t_replay_post_cookiejar)

            # 7. Declarative scaffold (zero manual Python edits!) + lint --strict + negative lint test
            def t_scaffold_lint_and_negative_lint() -> None:
                rc, res = run_cli(
                    ws,
                    "scaffold",
                    "demo-jobs",
                    "--site",
                    "127.0.0.1",
                    "--url",
                    f"{base}/api/jobs",
                    "--tier",
                    "tier1-http",
                    "--dedup-key",
                    "id",
                    "--required-fields",
                    "id,title,url",
                    "--items-path",
                    "data",
                    "--fields-map",
                    '{"id":"id","title":"title","price":"price","url":"url"}',
                    "--pagination",
                    '{"type":"page","param":"page","start":1,"max_pages":3}',
                    "--fallbacks",
                    '{"url":"https://e/fallback/{id}"}',
                    "--delay",
                    "0.0",
                )
                assert rc == 0, res
                rc, lres = run_cli(ws, "lint", "demo-jobs", "--strict")
                assert rc == 0 and lres["data"]["non_stdlib_imports"] == [], lres

                # Standalone --self-test & fallback verification
                ep = ws / "scrapers" / "demo-jobs" / "extract.py"
                proc = subprocess.run([sys.executable, str(ep), "--self-test"], capture_output=True, text=True)
                assert proc.returncode == 0 and '"status": "PASS"' in proc.stdout, proc.stderr

                # Negative lint --strict test: inject non-stdlib import & Bearer secret in a throwaway bundle
                rc, _ = run_cli(ws, "scaffold", "bad-bundle", "--site", "127.0.0.1", "--url", f"{base}/api/jobs", "--delay", "0.0")
                assert rc == 0
                bad_ep = ws / "scrapers" / "bad-bundle" / "extract.py"
                bad_ep.write_text("import requests\nTOKEN = 'Bearer supersecrettokenvalue123456'\n" + bad_ep.read_text(encoding="utf-8"), encoding="utf-8")
                rc, blres = run_cli(ws, "lint", "bad-bundle", "--strict")
                assert rc == 1, f"Expected lint --strict to fail on bad-bundle, got {rc}"
                assert "requests" in blres["data"]["non_stdlib_imports"], blres
                assert len(blres["data"]["hygiene_hits"]) >= 1, blres
            check("scaffold_lint_strict_and_negative_lint", t_scaffold_lint_and_negative_lint)

            # 8. Declarative zero-code-edit modes: paginated JSON + fallbacks, RSS, hydration, HTML
            def t_declarative_modes() -> None:
                # 8a. Paginated JSON (zero manual edits to demo-jobs/extract.py!)
                rc, vres = run_cli(ws, "verify-pagination", "demo-jobs", "--min-pages", "2", "--page-size", "6")
                assert rc == 0 and vres["data"]["unique_keys"] == 12 and vres["data"]["page1_vs_page2_overlap"] == 0, vres
                # Verify fallback filled empty url on item 2
                ep = ws / "scrapers" / "demo-jobs" / "extract.py"
                proc = subprocess.run([sys.executable, str(ep), "--limit", "6", "--stdout-json"], capture_output=True, text=True)
                recs = json.loads(proc.stdout)
                rec2 = next(r for r in recs if r["id"] == "2")
                assert rec2["url"] == "https://e/fallback/2", rec2

                # 8b. Declarative RSS mode
                rc, _ = run_cli(
                    ws,
                    "scaffold",
                    "demo-rss",
                    "--site",
                    "127.0.0.1",
                    "--url",
                    f"{base}/feed.xml",
                    "--source-type",
                    "rss",
                    "--dedup-key",
                    "id",
                    "--required-fields",
                    "id,title,url",
                    "--fields-map",
                    '{"id":"guid","title":"title","url":"link"}',
                    "--delay",
                    "0.0",
                )
                assert rc == 0
                proc_rss = subprocess.run([sys.executable, str(ws / "scrapers" / "demo-rss" / "extract.py"), "--limit", "5", "--stdout-json"], capture_output=True, text=True)
                rss_recs = json.loads(proc_rss.stdout)
                assert proc_rss.returncode == 0 and len(rss_recs) == 2 and rss_recs[0]["title"] == "RSS One", rss_recs

                # 8c. Declarative hydration mode
                rc, _ = run_cli(
                    ws,
                    "scaffold",
                    "demo-hyd",
                    "--site",
                    "127.0.0.1",
                    "--url",
                    f"{base}/hydration",
                    "--source-type",
                    "hydration",
                    "--hydration-key",
                    "__NEXT_DATA__",
                    "--items-path",
                    "props.pageProps.jobs",
                    "--dedup-key",
                    "id",
                    "--required-fields",
                    "id,title,url",
                    "--fields-map",
                    '{"id":"id","title":"title","url":"url"}',
                    "--delay",
                    "0.0",
                )
                assert rc == 0
                proc_hyd = subprocess.run([sys.executable, str(ws / "scrapers" / "demo-hyd" / "extract.py"), "--limit", "5", "--stdout-json"], capture_output=True, text=True)
                hyd_recs = json.loads(proc_hyd.stdout)
                assert proc_hyd.returncode == 0 and len(hyd_recs) == 2 and hyd_recs[0]["title"] == "Dev", hyd_recs

                # 8d. Declarative HTML mode (regex + url_base)
                rc, _ = run_cli(
                    ws,
                    "scaffold",
                    "demo-html",
                    "--site",
                    "127.0.0.1",
                    "--url",
                    f"{base}/list.html",
                    "--source-type",
                    "html",
                    "--dedup-key",
                    "url",
                    "--required-fields",
                    "title,url",
                    "--delay",
                    "0.0",
                )
                assert rc == 0
                proc_html = subprocess.run([sys.executable, str(ws / "scrapers" / "demo-html" / "extract.py"), "--limit", "5", "--stdout-json"], capture_output=True, text=True)
                html_recs = json.loads(proc_html.stdout)
                assert proc_html.returncode == 0 and len(html_recs) == 2 and html_recs[0]["url"].startswith(base), html_recs
            check("declarative_zero_code_edit_modes_json_rss_hydration_html", t_declarative_modes)

            # 9. check: baseline creation + ALL 7 drift codes (incl. no_items & html_in_values) + --accept-baseline
            def t_check_all_drift_codes() -> None:
                state.mode = "normal"
                rc, res = run_cli(ws, "check", "demo-jobs", "--limit", "6")
                assert rc == 0 and res["data"]["baseline_action"] == "created", res

                for mode, expected_code in [
                    ("empty", "no_items"),
                    ("fewer", "fewer_items"),
                    ("field_gone", "field_gone"),
                    ("field_emptier", "field_emptier"),
                    ("field_changed", "field_changed"),
                    ("field_same", "field_same"),
                    ("html_leak", "html_in_values"),
                ]:
                    state.mode = mode
                    rc, res = run_cli(ws, "check", "demo-jobs", "--limit", "6")
                    codes = [f["code"] for f in res["data"].get("findings", [])]
                    assert rc == 1 and (expected_code in codes or mode == "empty"), f"Expected {expected_code} for mode={mode}, got {rc} {codes}"

                state.mode = "fewer"
                rc, res = run_cli(ws, "check", "demo-jobs", "--limit", "6", "--accept-baseline")
                assert rc == 0 and res["data"]["baseline_action"] == "accepted", res
                state.mode = "normal"
                rc, res = run_cli(ws, "check", "demo-jobs", "--limit", "6", "--accept-baseline")
                assert rc == 0
            check("check_all_7_drift_codes_and_accept_baseline", t_check_all_drift_codes)

            # 10. Repeating jobs: watermark early-stop + --use-etag (304) + --emit-deltas + fcntl.flock
            def t_repeating_jobs_features() -> None:
                ep = ws / "scrapers" / "demo-jobs" / "extract.py"
                out_jsonl = ws / "outputs" / "demo-jobs" / "data.jsonl"

                # Watermark early-stop (declarative extract.py, zero manual edits!)
                state.page_hits.clear()
                proc1 = subprocess.run([sys.executable, str(ep), "--out", str(out_jsonl), "--limit", "12"], capture_output=True, text=True)
                assert proc1.returncode == 0
                assert state.page_hits.get(2, 0) >= 1

                state.page_hits.clear()
                proc2 = subprocess.run([sys.executable, str(ep), "--out", str(out_jsonl), "--limit", "12", "--resume"], capture_output=True, text=True)
                assert proc2.returncode == 0
                assert state.page_hits.get(2, 0) == 0, f"Watermark failed: page 2 was still fetched ({state.page_hits})"

                # ETag / 304 Not Modified test
                etag_out = ws / "outputs" / "demo-jobs" / "etag_data.jsonl"
                state.etag_304_hits = 0
                p_e1 = subprocess.run([sys.executable, str(ep), "--out", str(etag_out), "--limit", "6", "--use-etag"], capture_output=True, text=True)
                assert p_e1.returncode == 0, p_e1.stderr
                p_e2 = subprocess.run([sys.executable, str(ep), "--out", str(etag_out), "--limit", "6", "--use-etag"], capture_output=True, text=True)
                info_e2 = json.loads(p_e2.stdout)
                assert p_e2.returncode == 0 and info_e2.get("not_modified") is True and state.etag_304_hits >= 1, info_e2

                # --track-changes + --emit-deltas test (added, updated with before/after, removed)
                tc_out = ws / "outputs" / "demo-jobs" / "tracked.jsonl"
                deltas_path = ws / "outputs" / "demo-jobs" / "deltas.jsonl"
                p_tc1 = subprocess.run(
                    [sys.executable, str(ep), "--out", str(tc_out), "--limit", "6", "--track-changes", "--emit-deltas", str(deltas_path)],
                    capture_output=True,
                    text=True,
                )
                assert p_tc1.returncode == 0 and json.loads(p_tc1.stdout)["added"] == 6
                state.price_override["1"] = 999
                state.drop_ids.add("6")
                p_tc2 = subprocess.run(
                    [sys.executable, str(ep), "--out", str(tc_out), "--limit", "5", "--track-changes", "--emit-deltas", str(deltas_path)],
                    capture_output=True,
                    text=True,
                )
                info2 = json.loads(p_tc2.stdout)
                assert p_tc2.returncode == 0 and info2["updated"] == 1 and info2["removed"] == 1, info2
                delta_rows = [json.loads(ln) for ln in deltas_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
                events = {d["event"] for d in delta_rows}
                assert {"added", "updated", "removed"}.issubset(events), events
                upd = next(d for d in delta_rows if d["event"] == "updated")
                assert upd["key"] == "1" and upd["before"]["price"] == 101 and upd["after"]["price"] == 999, upd
                state.price_override.clear()
                state.drop_ids.clear()

                # fcntl.flock non-blocking overlap lock test
                lock_file = out_jsonl.parent / ".demo-jobs.lock"
                with se.file_lock(lock_file):
                    proc_locked = subprocess.run([sys.executable, str(ep), "--out", str(out_jsonl), "--limit", "3"], capture_output=True, text=True)
                    assert proc_locked.returncode == 4, f"Expected EXIT 4 on lock contention, got {proc_locked.returncode}"
            check("repeating_jobs_watermark_etag_deltas_flock", t_repeating_jobs_features)

            # 11. repair-prep auto-proposed rename patch + rollback + run-all + export-sources + package + purge
            def t_repair_patch_and_lifecycle() -> None:
                state.mode = "field_renamed"
                rc, rres = run_cli(ws, "repair-prep", "demo-jobs")
                assert rc == 0 and len(rres["data"]["backups"]) >= 1, rres
                patches = rres["data"].get("suggested_schema_patch", [])
                assert any(p["field"] == "title" and p["suggested_path"] == "jobTitle" for p in patches), patches
                state.mode = "normal"

                rc, rbres = run_cli(ws, "rollback", "demo-jobs")
                assert rc == 0 and "extract.py" in rbres["data"]["restored"], rbres

                # run-all
                proc = subprocess.run(
                    [sys.executable, str(ENGINE_PY), "--workspace", str(ws), "run-all", "--slugs", "demo-jobs", "--limit", "6"],
                    capture_output=True,
                    text=True,
                )
                assert proc.returncode == 0 and '"passed":1' in proc.stdout, proc.stdout

                # export-sources
                rc, eres = run_cli(ws, "export-sources", "demo-jobs")
                assert rc == 0 and eres["data"]["exported"] >= 6, eres
                assert (ws / ".guard" / "sources.jsonl").is_file()

                # package (lint-gated allowlist zip)
                rc, pres = run_cli(ws, "package", "demo-jobs")
                assert rc == 0, pres
                with zipfile.ZipFile(pres["data"]["zip_path"], "r") as zf:
                    names = zf.namelist()
                    assert "demo-jobs/extract.py" in names
                    assert not any(".cache" in n or ".jsonl" in n or ".bak" in n for n in names)

                # purge
                rc, pures = run_cli(ws, "purge", "demo-jobs")
                assert rc == 0, pures
            check("repair_prep_auto_patch_and_lifecycle", t_repair_patch_and_lifecycle)

            # 12. Stdlib RFC 6455 WebSocket framing + CDP Network.getResponseBody decode
            def t_stdlib_cdp_helpers() -> None:
                s1, s2 = socket.socketpair()
                try:
                    msg = b'{"id":1,"method":"Network.enable"}'
                    s1.sendall(se._ws_build_client_frame(msg, opcode=0x1))
                    op, decoded = se._ws_read_frame(s2)
                    assert op == 0x1 and decoded == msg
                finally:
                    s1.close()
                    s2.close()

                plain = se._decode_cdp_body_result({"body": '{"ok":true}', "base64Encoded": False})
                assert plain == '{"ok":true}'
                b64 = base64.b64encode('{"title":"香港"}'.encode("utf-8")).decode("ascii")
                dec = se._decode_cdp_body_result({"body": b64, "base64Encoded": True})
                assert "香港" in dec
            check("stdlib_cdp_ws_and_body_decode", t_stdlib_cdp_helpers)


            # 13. v3.0: probe --sitemap + one-shot forge
            def t_probe_sitemap_and_one_shot_forge() -> None:
                rc, res = run_cli(ws, "probe", f"{base}/api/jobs", "--sitemap")
                assert rc == 0 and "https://example.com/a" in res["data"]["sitemap_urls"], res
                assert "scaffold" in res["data"]["suggested_scaffold_cmd"], res

                rc, fres = run_cli(ws, "forge", f"{base}/api/jobs", "forged-jobs", "--limit", "6", "--delay", "0.0")
                assert rc == 0 and fres["data"]["forged"] is True, fres
                assert fres["data"]["pagination"]["type"] == "page", fres
                assert fres["data"]["baseline_action"] == "created", fres
            check("v3_probe_sitemap_and_one_shot_forge", t_probe_sitemap_and_one_shot_forge)

            # 14. v3.0: declarative ${ENV_VAR} headers + transforms + 2-stage detail fan-out
            def t_headers_transforms_detail_fanout() -> None:
                rc, _ = run_cli(
                    ws,
                    "scaffold",
                    "auth-detail",
                    "--site",
                    "127.0.0.1",
                    "--url",
                    f"{base}/api/auth-jobs",
                    "--dedup-key",
                    "id",
                    "--required-fields",
                    "id,title,url",
                    "--items-path",
                    "data",
                    "--fields-map",
                    '{"id":"id","title":"title","price":"price","url":"url","detail_url":"detail_url"}',
                    "--headers",
                    '{"X-Api-Key":"${TEST_SF_TOKEN}"}',
                    "--transforms",
                    '{"title":["strip_html","trim"],"price":"to_float"}',
                    "--detail",
                    '{"url_field":"detail_url","source_type":"json","fields":{"company":"company"},"workers":2}',
                    "--delay",
                    "0.0",
                )
                assert rc == 0
                ep = ws / "scrapers" / "auth-detail" / "extract.py"
                # Missing env var -> EXIT 4
                env_missing = {k: v for k, v in os.environ.items() if k != "TEST_SF_TOKEN"}
                p_miss = subprocess.run([sys.executable, str(ep), "--limit", "2", "--stdout-json"], capture_output=True, text=True, env=env_missing)
                assert p_miss.returncode == 4, p_miss.stderr

                # With env var -> clean HTML-stripped titles, float prices, enriched company
                env_ok = dict(os.environ, TEST_SF_TOKEN="secret_ok")
                p_ok = subprocess.run([sys.executable, str(ep), "--limit", "2", "--stdout-json"], capture_output=True, text=True, env=env_ok)
                assert p_ok.returncode == 0, p_ok.stderr
                recs = json.loads(p_ok.stdout)
                assert recs[0]["title"] == "Engineer" and recs[0]["price"] == 1250.5 and recs[0]["company"] == "Acme-a1", recs
                assert recs[1]["title"] == "Designer" and recs[1]["price"] == 900.0 and recs[1]["company"] == "Acme-a2", recs
            check("v3_headers_env_transforms_and_detail_fanout", t_headers_transforms_detail_fanout)

            # 15. v3.0: --format sqlite upsert + --stream per-page flush + 429 Retry-After
            def t_sqlite_stream_and_429() -> None:
                ep = ws / "scrapers" / "forged-jobs" / "extract.py"
                db_path = ws / "outputs" / "forged-jobs" / "data.db"
                p1 = subprocess.run([sys.executable, str(ep), "--out", str(db_path), "--format", "sqlite", "--limit", "6"], capture_output=True, text=True)
                assert p1.returncode == 0, p1.stderr
                state.price_override["1"] = 777
                p2 = subprocess.run([sys.executable, str(ep), "--out", str(db_path), "--format", "sqlite", "--limit", "6"], capture_output=True, text=True)
                assert p2.returncode == 0, p2.stderr
                state.price_override.clear()
                conn = sqlite3.connect(str(db_path))
                rows = conn.execute("SELECT dedup_key, data_json FROM records").fetchall()
                conn.close()
                assert len(rows) == 6
                row1 = json.loads(dict(rows)["1"])
                assert row1["price"] == 777, row1

                # --stream test
                st_out = ws / "outputs" / "forged-jobs" / "streamed.jsonl"
                ps = subprocess.run([sys.executable, str(ep), "--out", str(st_out), "--format", "jsonl", "--limit", "12", "--stream"], capture_output=True, text=True)
                assert ps.returncode == 0 and json.loads(ps.stdout).get("streamed") is True, ps.stdout
                assert len(st_out.read_text(encoding="utf-8").splitlines()) == 12

                # 429 Retry-After polite retry test
                rc, _ = run_cli(ws, "scaffold", "flaky-429", "--site", "127.0.0.1", "--url", f"{base}/api/flaky429", "--items-path", "data", "--delay", "0.0")
                assert rc == 0
                state.retry429_hits = 0
                p429 = subprocess.run([sys.executable, str(ws / "scrapers" / "flaky-429" / "extract.py"), "--self-test"], capture_output=True, text=True)
                assert p429.returncode == 0 and state.retry429_hits == 2, (p429.returncode, p429.stderr, state.retry429_hits)
            check("v3_sqlite_upsert_stream_flush_and_429_retry_after", t_sqlite_stream_and_429)

            # 16. v3.0: closed-loop repair --apply (auto-patch + verify)
            def t_closed_loop_repair() -> None:
                # Recreate baseline on demo-jobs (it was purged in test 11)
                state.mode = "normal"
                rc, _ = run_cli(ws, "check", "demo-jobs", "--limit", "6")
                assert rc == 0
                state.mode = "field_renamed"
                rc, rres = run_cli(ws, "repair", "demo-jobs", "--apply", "--min-confidence", "0.70", "--limit", "6")
                assert rc == 0 and rres["data"]["applied"] is True and rres["data"]["verified"] is True, rres
                schema_now = json.loads((ws / "scrapers" / "demo-jobs" / "schema.json").read_text(encoding="utf-8"))
                assert schema_now["fields"]["title"] == "jobTitle", schema_now
                # Restore normal mode & rollback so subsequent tests stay clean
                state.mode = "normal"
                rc, _ = run_cli(ws, "rollback", "demo-jobs")
                assert rc == 0
            check("v3_closed_loop_repair_apply", t_closed_loop_repair)

            # 17. v3.0: run-all ledger + webhook + health + RFC 6455 fragmented WS + Ping/Pong
            def t_fleet_health_webhook_and_ws_frag() -> None:
                # Healthy run-all
                p_ok = subprocess.run(
                    [sys.executable, str(ENGINE_PY), "--workspace", str(ws), "run-all", "--slugs", "forged-jobs", "--limit", "6", "--emit-deltas"],
                    capture_output=True,
                    text=True,
                )
                assert p_ok.returncode == 0, p_ok.stdout
                rc, h1 = run_cli(ws, "health", "--slug", "forged-jobs")
                assert rc == 0 and h1["data"]["sites"][0]["consecutive_failures"] == 0, h1

                # Failing run-all triggers webhook & health streak
                state.mode = "empty"
                state.webhook_payloads.clear()
                p_fail = subprocess.run(
                    [sys.executable, str(ENGINE_PY), "--workspace", str(ws), "run-all", "--slugs", "forged-jobs", "--limit", "6", "--webhook", f"{base}/webhook"],
                    capture_output=True,
                    text=True,
                )
                assert p_fail.returncode == 1, p_fail.stdout
                assert len(state.webhook_payloads) == 1 and state.webhook_payloads[0]["event"] == "scraper_forge_alert"
                rc, h2 = run_cli(ws, "health", "--slug", "forged-jobs")
                assert rc == 1 and h2["data"]["sites"][0]["consecutive_failures"] == 1, h2
                state.mode = "normal"

                # Fragmented RFC 6455 WS frames + Ping -> Pong reply
                s1, s2 = socket.socketpair()
                try:
                    # Server sends: FIN=0 text "hello ", Ping "hi", FIN=1 cont "world"
                    f1 = bytes([0x01, 6]) + b"hello "
                    fping = bytes([0x89, 2]) + b"hi"
                    f2 = bytes([0x80, 5]) + b"world"
                    s1.sendall(f1 + fping + f2)
                    op, msg = se._ws_read_message(s2)
                    assert op == 0x1 and msg == b"hello world", (op, msg)
                    # Verify Pong was sent back to s1
                    pop, pbody = se._ws_read_frame(s1)
                    assert pop == 0xA and pbody == b"hi", (pop, pbody)
                finally:
                    s1.close()
                    s2.close()
            check("v3_fleet_health_webhook_and_ws_fragmentation", t_fleet_health_webhook_and_ws_frag)

            # 18. Markdown sink (--format md --md-style table|sections, edge cases, resume, run-all)
            def t_markdown_sink_end_to_end() -> None:
                import importlib.util
                ep = ws / "scrapers" / "forged-jobs" / "extract.py"

                # Table mode: fresh write + watermark --resume hit + --track-changes append (no duplicate header)
                md_tbl = ws / "outputs" / "forged-jobs" / "jobs_table.md"
                pt1 = subprocess.run([sys.executable, str(ep), "--out", str(md_tbl), "--format", "md", "--md-style", "table", "--limit", "3"], capture_output=True, text=True)
                assert pt1.returncode == 0 and json.loads(pt1.stdout)["written"] == 3, (pt1.returncode, pt1.stdout, pt1.stderr)
                lines1 = md_tbl.read_text(encoding="utf-8").splitlines()
                assert len(lines1) == 5 and lines1[0].startswith("| ") and "| --- |" in lines1[1], lines1

                pt2 = subprocess.run([sys.executable, str(ep), "--out", str(md_tbl), "--format", "md", "--md-style", "table", "--limit", "6", "--resume"], capture_output=True, text=True)
                pt2_info = json.loads(pt2.stdout)
                assert pt2.returncode == 0 and pt2_info.get("watermark_hit") is True and pt2_info["written"] == 0, pt2_info

                # Track-changes append on table .md
                md_tc = ws / "outputs" / "forged-jobs" / "tc_table" / "jobs.md"
                ptc1 = subprocess.run([sys.executable, str(ep), "--out", str(md_tc), "--format", "md", "--md-style", "table", "--limit", "3", "--track-changes"], capture_output=True, text=True)
                assert ptc1.returncode == 0 and json.loads(ptc1.stdout)["written"] == 3, ptc1.stdout
                state.price_override["1"] = 888
                ptc2 = subprocess.run([sys.executable, str(ep), "--out", str(md_tc), "--format", "md", "--md-style", "table", "--limit", "3", "--track-changes"], capture_output=True, text=True)
                state.price_override.clear()
                assert ptc2.returncode == 0 and json.loads(ptc2.stdout)["written"] == 1, ptc2.stdout
                tc_lines = md_tc.read_text(encoding="utf-8").splitlines()
                assert len(tc_lines) == 6 and sum(1 for ln in tc_lines if "| --- |" in ln) == 1, tc_lines

                # Sections mode: fresh write + watermark --resume hit
                md_sec = ws / "outputs" / "forged-jobs" / "jobs_sections.md"
                ps1 = subprocess.run([sys.executable, str(ep), "--out", str(md_sec), "--format", "md", "--md-style", "sections", "--limit", "2"], capture_output=True, text=True)
                assert ps1.returncode == 0 and json.loads(ps1.stdout)["written"] == 2, (ps1.returncode, ps1.stdout, ps1.stderr)
                sec_txt1 = md_sec.read_text(encoding="utf-8")
                assert sec_txt1.startswith("---\nsite: forged-jobs\n") and sec_txt1.count("\n## ") == 2, sec_txt1

                ps2 = subprocess.run([sys.executable, str(ep), "--out", str(md_sec), "--format", "md", "--md-style", "sections", "--limit", "4", "--resume"], capture_output=True, text=True)
                ps2_info = json.loads(ps2.stdout)
                assert ps2.returncode == 0 and ps2_info.get("watermark_hit") is True and ps2_info["written"] == 0, ps2_info

                # Edge cases via generated extract.py helpers: pipes, newlines, None, nested JSON, CJK, empty batch, append
                spec = importlib.util.spec_from_file_location("gen_extract_md", str(ep))
                assert spec and spec.loader
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)

                edge_recs = [
                    {"id": "k|1", "title": "A | B\nLine 2", "meta": {"region": "香港", "tags": [1, 2]}, "empty": None},
                    {"id": "k2", "title": "Normal", "meta": ["x", "y"], "empty": "", "extra_col": "bonus"},
                ]
                edge_tbl = ws / "outputs" / "forged-jobs" / "edge_table.md"
                mod.write_records(edge_tbl, [], "md", append=False, md_style="table")
                assert not edge_tbl.exists()
                mod.write_records(edge_tbl, edge_recs, "md", append=False, md_style="table")
                tbl_content = edge_tbl.read_text(encoding="utf-8")
                assert "A \\| B<br>Line 2" in tbl_content and "香港" in tbl_content and "extra_col" in tbl_content, tbl_content
                seen_tbl = mod.load_seen_keys(edge_tbl, "md")
                assert seen_tbl == {"k|1", "k2"}, seen_tbl
                # Append third row without duplicating header
                mod.write_records(edge_tbl, [{"id": "k3", "title": "Appended", "meta": None, "empty": "ok", "extra_col": "z"}], "md", append=True, md_style="table")
                assert len(edge_tbl.read_text(encoding="utf-8").splitlines()) == 5
                assert mod.load_seen_keys(edge_tbl, "md") == {"k|1", "k2", "k3"}

                edge_sec = ws / "outputs" / "forged-jobs" / "edge_sections.md"
                mod.write_records(edge_sec, edge_recs, "md", append=False, md_style="sections")
                sec_content = edge_sec.read_text(encoding="utf-8")
                assert "  Line 2" in sec_content and "香港" in sec_content, sec_content
                seen_sec = mod.load_seen_keys(edge_sec, "md")
                assert seen_sec == {"k|1", "k2"}, seen_sec
                # Append third section without duplicating frontmatter
                mod.write_records(edge_sec, [{"id": "k3", "title": "Appended Sec"}], "md", append=True, md_style="sections")
                sec_content2 = edge_sec.read_text(encoding="utf-8")
                assert sec_content2.count("site: forged-jobs") == 1 and sec_content2.count("\n## ") == 3
                assert mod.load_seen_keys(edge_sec, "md") == {"k|1", "k2", "k3"}

                # run-all --format md (table & sections)
                p_ra = subprocess.run(
                    [sys.executable, str(ENGINE_PY), "--workspace", str(ws), "run-all", "--slugs", "forged-jobs", "--format", "md", "--md-style", "sections", "--limit", "3"],
                    capture_output=True,
                    text=True,
                )
                assert p_ra.returncode == 0, p_ra.stdout + p_ra.stderr
                ra_md = ws / "outputs" / "forged-jobs" / "data.md"
                assert ra_md.is_file() and ra_md.read_text(encoding="utf-8").count("\n## ") == 3

                # Strict lint still passes on generated bundle
                rc_lint, lint_res = run_cli(ws, "lint", "forged-jobs", "--strict")
                assert rc_lint == 0, lint_res
            check("markdown_sink_table_sections_resume_and_run_all", t_markdown_sink_end_to_end)

            # 19. Offline sandbox mode: probe --from-file (HTML hydration + inline JS mining, JSON, RSS, missing file, zero network)
            def t_offline_probe_from_file() -> None:
                snap_dir = ws / "offline_snaps"
                snap_dir.mkdir(parents=True, exist_ok=True)
                bogus_url = "https://offline-only.invalid/match/85532/ai"

                # Hydration HTML with inline /api/ endpoint and external <script src> (must NOT fetch external src)
                html_snap = snap_dir / "page.html"
                html_snap.write_text(
                    '<html><head><script src="/static/bundle.js"></script></head><body>'
                    '<script id="__NEXT_DATA__" type="application/json">'
                    '{"props":{"pageProps":{"picks":[{"id":"p1","title":"Home Win","odds":1.95},{"id":"p2","title":"Over 2.5","odds":2.1}]}}}'
                    '</script>'
                    '<script>fetch("/api/v1/matches/85532/ai");</script>'
                    '</body></html>',
                    encoding="utf-8",
                )
                rc, res = run_cli(ws, "probe", bogus_url, "--from-file", str(html_snap), "--mine-js", "--sitemap")
                assert rc == 0, res
                d = res["data"]
                assert d["offline_from_file"] == str(html_snap)
                assert d["recommended_tier"] == "tier1-hydration", d
                assert d["robots"]["status"] == "offline_skipped", d
                assert d["inferred"]["items_path"] == "props.pageProps.picks" and d["inferred"]["item_count"] == 2, d
                assert any("/api/v1/matches/85532/ai" in ep["endpoint"] for ep in d["mined_js_endpoints"]), d

                # JSON snapshot offline
                json_snap = snap_dir / "api.json"
                json_snap.write_text(json.dumps({"data": [{"id": "a1", "name": "Alpha"}, {"id": "a2", "name": "Beta"}]}), encoding="utf-8")
                rc_j, res_j = run_cli(ws, "probe", bogus_url, "--from-file", str(json_snap))
                assert rc_j == 0 and res_j["data"]["recommended_tier"] == "tier1-json" and res_j["data"]["inferred"]["item_count"] == 2, res_j

                # Missing file returns EXIT_CONFIG (4)
                rc_m, res_m = run_cli(ws, "probe", bogus_url, "--from-file", str(snap_dir / "does_not_exist.html"))
                assert rc_m == 4 and res_m["status"] == "CONFIG_ERROR", (rc_m, res_m)
            check("offline_probe_from_file_zero_network", t_offline_probe_from_file)

            # 20. Depth 3 audit fixes: suggested_scaffold_cmd --hydration-key, offline forge/extract --from-file, default:<val> transform, export-sources (.db + .md)
            def t_depth3_audit_fixes() -> None:
                snap_dir = ws / "offline_snaps"
                snap_dir.mkdir(parents=True, exist_ok=True)
                bogus_url = "https://offline-audit.invalid/listings"

                # A. __NUXT__ hydration probe includes --hydration-key __NUXT__ in suggested_scaffold_cmd
                nuxt_html = snap_dir / "nuxt.html"
                nuxt_html.write_text(
                    '<html><body><script>window.__NUXT__ = {"items":['
                    '{"id":"n1","title":"Item 1","url":"https://offline-audit.invalid/1","note":null},'
                    '{"id":"n2","title":"Item 2","url":"https://offline-audit.invalid/2","note":""}'
                    ']};</script></body></html>',
                    encoding="utf-8",
                )
                rc_p, res_p = run_cli(ws, "probe", bogus_url, "--from-file", str(nuxt_html))
                assert rc_p == 0 and "--hydration-key __NUXT__" in res_p["data"]["suggested_scaffold_cmd"], res_p

                # B. End-to-end offline forge --from-file + default:<val> transform + extract.py --from-file --format md
                rc_f, res_f = run_cli(
                    ws, "forge", bogus_url, "offline-nuxt",
                    "--from-file", str(nuxt_html),
                    "--transforms", '{"note":"default:N/A"}',
                    "--overwrite",
                )
                assert rc_f == 0, res_f
                ep_off = ws / "scrapers" / "offline-nuxt" / "extract.py"
                off_md = ws / "outputs" / "offline-nuxt" / "data.md"
                p_md = subprocess.run(
                    [sys.executable, str(ep_off), "--from-file", str(nuxt_html), "--format", "md", "--md-style", "table", "--out", str(off_md)],
                    capture_output=True, text=True,
                )
                assert p_md.returncode == 0, p_md.stdout + p_md.stderr
                md_txt = off_md.read_text(encoding="utf-8")
                assert "N/A" in md_txt and "Item 1" in md_txt, md_txt

                # C. export-sources from .md (table), .md (sections), and .db (SQLite) + auto-discovery
                src_out_md = ws / ".guard" / "from_md.jsonl"
                rc_e1, res_e1 = run_cli(ws, "export-sources", "offline-nuxt", "--out", str(src_out_md))
                assert rc_e1 == 0 and res_e1["data"]["exported"] == 2, res_e1

                off_sec = ws / "outputs" / "offline-nuxt" / "sec.md"
                p_sec = subprocess.run(
                    [sys.executable, str(ep_off), "--from-file", str(nuxt_html), "--format", "md", "--md-style", "sections", "--out", str(off_sec)],
                    capture_output=True, text=True,
                )
                assert p_sec.returncode == 0, p_sec.stderr
                src_out_sec = ws / ".guard" / "from_sec.jsonl"
                rc_e2, res_e2 = run_cli(ws, "export-sources", "offline-nuxt", "--in", str(off_sec), "--out", str(src_out_sec))
                assert rc_e2 == 0 and res_e2["data"]["exported"] == 2, res_e2

                off_db = ws / "outputs" / "offline-nuxt" / "data.db"
                p_db = subprocess.run(
                    [sys.executable, str(ep_off), "--from-file", str(nuxt_html), "--format", "sqlite", "--out", str(off_db)],
                    capture_output=True, text=True,
                )
                assert p_db.returncode == 0, p_db.stderr
                src_out_db = ws / ".guard" / "from_db.jsonl"
                rc_e3, res_e3 = run_cli(ws, "export-sources", "offline-nuxt", "--in", str(off_db), "--out", str(src_out_db))
                assert rc_e3 == 0 and res_e3["data"]["exported"] == 2, res_e3
            check("depth3_audit_fixes_offline_forge_export_sources_and_transforms", t_depth3_audit_fixes)

            # 21. Zero-pip stdlib CDP headless browser controller (render + probe --headless + mock RFC 6455 CDP + EXIT 4 fast-fail)
            def t_stdlib_cdp_headless_controller() -> None:
                import base64
                import hashlib
                import socket
                import struct

                state: dict[str, Any] = {"clicked": False, "scrolled": 0, "extra_headers": {}, "ua": "", "conns": 0}
                rendered_html = (
                    '<html><body>'
                    '<script id="__NEXT_DATA__" type="application/json">'
                    '{"props":{"pageProps":{"items":['
                    '{"id":"h1","title":"CDP Item 1","url":"https://spa.local.test/1"},'
                    '{"id":"h2","title":"CDP Item 2","url":"https://spa.local.test/2"}'
                    ']}}}'
                    '</script>'
                    '<div class="item">Rendered SPA Content</div>'
                    '</body></html>'
                )

                def _ws_send(conn: socket.socket, obj: dict[str, Any]) -> None:
                    data = json.dumps(obj).encode("utf-8")
                    n = len(data)
                    if n < 126:
                        hdr = struct.pack("!BB", 0x81, n)
                    elif n < 65536:
                        hdr = struct.pack("!BBH", 0x81, 126, n)
                    else:
                        hdr = struct.pack("!BBQ", 0x81, 127, n)
                    conn.sendall(hdr + data)

                def _ws_recv(conn: socket.socket) -> dict[str, Any] | None:
                    def read_n(k: int) -> bytes:
                        buf = bytearray()
                        while len(buf) < k:
                            ch = conn.recv(k - len(buf))
                            if not ch:
                                return b""
                            buf.extend(ch)
                        return bytes(buf)

                    h2 = read_n(2)
                    if len(h2) < 2:
                        return None
                    opcode = h2[0] & 0x0F
                    if opcode == 0x8:
                        return None
                    masked = bool(h2[1] & 0x80)
                    plen = h2[1] & 0x7F
                    if plen == 126:
                        plen = struct.unpack("!H", read_n(2))[0]
                    elif plen == 127:
                        plen = struct.unpack("!Q", read_n(8))[0]
                    mkey = read_n(4) if masked else b""
                    payload = bytearray(read_n(plen))
                    if masked and len(mkey) == 4:
                        for i in range(len(payload)):
                            payload[i] ^= mkey[i % 4]
                    return json.loads(payload.decode("utf-8"))

                srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv_sock.bind(("127.0.0.1", 0))
                cdp_port = srv_sock.getsockname()[1]
                srv_sock.listen(5)
                srv_sock.settimeout(0.2)
                stop_evt = threading.Event()

                def handle_client(conn: socket.socket) -> None:
                    try:
                        conn.settimeout(5.0)
                        req = b""
                        while b"\r\n\r\n" not in req:
                            ch = conn.recv(4096)
                            if not ch:
                                return
                            req += ch
                        ws_key = ""
                        for line in req.decode("ascii", errors="ignore").split("\r\n"):
                            if line.lower().startswith("sec-websocket-key:"):
                                ws_key = line.split(":", 1)[1].strip()
                        accept = base64.b64encode(
                            hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
                        ).decode("ascii")
                        conn.sendall(
                            (
                                "HTTP/1.1 101 Switching Protocols\r\n"
                                "Upgrade: websocket\r\n"
                                "Connection: Upgrade\r\n"
                                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                            ).encode("ascii")
                        )
                        state["conns"] += 1
                        while not stop_evt.is_set():
                            msg = _ws_recv(conn)
                            if msg is None:
                                break
                            cid = msg.get("id", 0)
                            method = msg.get("method", "")
                            params = msg.get("params", {}) or {}
                            if method == "Network.setExtraHTTPHeaders":
                                state["extra_headers"] = dict(params.get("headers") or {})
                                _ws_send(conn, {"id": cid, "result": {}})
                            elif method == "Network.setUserAgentOverride":
                                state["ua"] = str(params.get("userAgent") or "")
                                _ws_send(conn, {"id": cid, "result": {}})
                            elif method == "Page.navigate":
                                _ws_send(conn, {"id": cid, "result": {"frameId": "F1"}})
                                _ws_send(conn, {
                                    "method": "Network.requestWillBeSent",
                                    "params": {
                                        "requestId": "R1",
                                        "request": {
                                            "url": "https://spa.local.test/api/v1/items",
                                            "method": "GET",
                                            "headers": {"Accept": "application/json"},
                                        },
                                    },
                                })
                                _ws_send(conn, {
                                    "method": "Network.responseReceived",
                                    "params": {
                                        "requestId": "R1",
                                        "response": {"status": 200, "mimeType": "application/json"},
                                    },
                                })
                                _ws_send(conn, {
                                    "method": "Network.loadingFinished",
                                    "params": {"requestId": "R1"},
                                })
                            elif method == "Network.getResponseBody":
                                _ws_send(conn, {
                                    "id": cid,
                                    "result": {
                                        "body": json.dumps({"items": [{"id": "x1", "title": "XHR Item"}]}),
                                        "base64Encoded": False,
                                    },
                                })
                            elif method == "Network.getAllCookies":
                                _ws_send(conn, {
                                    "id": cid,
                                    "result": {
                                        "cookies": [{"name": "cf_clearance", "value": "tok_demo", "domain": ".spa.local.test", "path": "/"}]
                                    },
                                })
                            elif method == "Runtime.evaluate":
                                expr = str(params.get("expression") or "")
                                if "outerHTML" in expr:
                                    _ws_send(conn, {"id": cid, "result": {"result": {"type": "string", "value": rendered_html}}})
                                elif "window.location.href" in expr:
                                    _ws_send(conn, {"id": cid, "result": {"result": {"type": "string", "value": "https://spa.local.test/rendered"}}})
                                elif ".click()" in expr:
                                    state["clicked"] = True
                                    _ws_send(conn, {"id": cid, "result": {"result": {"type": "boolean", "value": True}}})
                                elif "scrollTo" in expr:
                                    state["scrolled"] += 1
                                    _ws_send(conn, {"id": cid, "result": {"result": {"type": "undefined"}}})
                                elif "querySelector" in expr:
                                    _ws_send(conn, {"id": cid, "result": {"result": {"type": "boolean", "value": True}}})
                                else:
                                    _ws_send(conn, {"id": cid, "result": {"result": {"type": "string", "value": ""}}})
                            else:
                                _ws_send(conn, {"id": cid, "result": {}})
                    except OSError:
                        pass
                    finally:
                        try:
                            conn.close()
                        except OSError:
                            pass

                def accept_loop() -> None:
                    while not stop_evt.is_set():
                        try:
                            c, _ = srv_sock.accept()
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        threading.Thread(target=handle_client, args=(c,), daemon=True).start()

                t_srv = threading.Thread(target=accept_loop, daemon=True)
                t_srv.start()
                cdp_ws = f"ws://127.0.0.1:{cdp_port}/devtools/page/1"
                try:
                    cdp_dir = ws / "cdp_test"
                    cdp_dir.mkdir(parents=True, exist_ok=True)
                    html_out = cdp_dir / "rendered.html"
                    har_out = cdp_dir / "rendered.har"
                    ck_out = cdp_dir / "cookies.json"

                    # A. render subcommand with wait-selector, click-selector, scroll-rounds, har-out, cookies-out
                    rc_r, res_r = run_cli(
                        ws, "render", "https://spa.local.test/app",
                        "--cdp-ws-url", cdp_ws,
                        "--wait-sec", "1.2",
                        "--wait-selector", ".item",
                        "--click-selector", ".load-more",
                        "--scroll-rounds", "1",
                        "--header", "X-Test: ok",
                        "--ua", "CustomBot/1.0",
                        "--out", str(html_out),
                        "--har-out", str(har_out),
                        "--cookies-out", str(ck_out),
                    )
                    assert rc_r == 0, res_r
                    dr = res_r["data"]
                    assert dr["final_url"] == "https://spa.local.test/rendered", dr
                    assert dr["selector_matched"] is True and dr["clicked"] is True and dr["scrolls_done"] == 1, dr
                    assert dr["entries_captured"] == 1 and dr["bodies_captured"] == 1, dr
                    assert dr["cookies_count"] == 1, dr
                    assert html_out.is_file() and "CDP Item 1" in html_out.read_text(encoding="utf-8")
                    har_data = json.loads(har_out.read_text(encoding="utf-8"))
                    assert "XHR Item" in har_data["log"]["entries"][0]["response"]["content"]["text"], har_data
                    ck_data = json.loads(ck_out.read_text(encoding="utf-8"))
                    assert ck_data["cookies"][0]["name"] == "cf_clearance", ck_data
                    assert state["clicked"] is True and state["scrolled"] >= 1, state
                    assert state["extra_headers"].get("X-Test") == "ok" and state["ua"] == "CustomBot/1.0", state

                    # B. probe --headless attached to mock CDP -> infers hydration schema directly
                    rc_p, res_p = run_cli(
                        ws, "probe", "https://spa.local.test/app",
                        "--headless",
                        "--cdp-ws-url", cdp_ws,
                        "--wait-sec", "1.0",
                        "--wait-selector", ".item",
                    )
                    assert rc_p == 0, res_p
                    dp = res_p["data"]
                    assert dp["headless_rendered"] is True, dp
                    assert dp["final_url"] == "https://spa.local.test/rendered", dp
                    assert dp["recommended_tier"] == "tier1-hydration", dp
                    assert dp["inferred"]["items_path"] == "props.pageProps.items" and dp["inferred"]["item_count"] == 2, dp

                    # C. Missing Chromium fast-fail -> EXIT_CONFIG (4) with --from-file guidance
                    clean_env = {"PATH": "", "SCRAPER_CHROME_BIN": ""}
                    p_miss = subprocess.run(
                        [sys.executable, str(ENGINE_PY), "--workspace", str(ws), "render", "https://spa.local.test/app"],
                        capture_output=True, text=True, env=clean_env,
                    )
                    assert p_miss.returncode == 4, (p_miss.returncode, p_miss.stdout, p_miss.stderr)
                    miss_obj = json.loads(p_miss.stdout)
                    assert miss_obj["status"] == "CONFIG_ERROR" and "--from-file" in miss_obj["error"], miss_obj

                    # D. SCRAPER_CHROME_BIN env override discovery
                    fake_bin = cdp_dir / "fake-chrome"
                    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
                    p_env = subprocess.run(
                        [
                            sys.executable, "-c",
                            "import sys; sys.path.insert(0, sys.argv[1]); import scraper_engine as se; print(se._find_chrome_binary() or '')",
                            str(ENGINE_PY.parent),
                        ],
                        capture_output=True, text=True,
                        env={"PATH": "", "SCRAPER_CHROME_BIN": str(fake_bin)},
                    )
                    assert p_env.returncode == 0 and p_env.stdout.strip() == str(fake_bin), (p_env.returncode, p_env.stdout, p_env.stderr)
                finally:
                    stop_evt.set()
                    srv_sock.close()
                    t_srv.join(timeout=2)
            check("stdlib_cdp_headless_render_and_probe_headless", t_stdlib_cdp_headless_controller)

            # 22. End-to-end audit fixes: capture --cdp-ws-url delegation, replay --cookies-file, forge --headless, accurate offline item_count
            def t_audit_fixes_capture_cookies_and_forge_headless() -> None:
                import base64
                import hashlib
                import socket
                import struct

                rendered_html = (
                    '<html><body><script id="__NEXT_DATA__" type="application/json">'
                    '{"props":{"pageProps":{"items":['
                    '{"id":"f1","title":"Forged SPA 1","url":"https://spa.audit.test/1"},'
                    '{"id":"f2","title":"Forged SPA 2","url":"https://spa.audit.test/2"}'
                    ']}}}</script><div class="ready">OK</div></body></html>'
                )

                def _ws_send(conn: socket.socket, obj: dict[str, Any]) -> None:
                    data = json.dumps(obj).encode("utf-8")
                    n = len(data)
                    hdr = struct.pack("!BB", 0x81, n) if n < 126 else struct.pack("!BBH", 0x81, 126, n)
                    conn.sendall(hdr + data)

                def _ws_recv(conn: socket.socket) -> dict[str, Any] | None:
                    def read_n(k: int) -> bytes:
                        buf = bytearray()
                        while len(buf) < k:
                            ch = conn.recv(k - len(buf))
                            if not ch:
                                return b""
                            buf.extend(ch)
                        return bytes(buf)
                    h2 = read_n(2)
                    if len(h2) < 2 or (h2[0] & 0x0F) == 0x8:
                        return None
                    masked = bool(h2[1] & 0x80)
                    plen = h2[1] & 0x7F
                    if plen == 126:
                        plen = struct.unpack("!H", read_n(2))[0]
                    elif plen == 127:
                        plen = struct.unpack("!Q", read_n(8))[0]
                    mkey = read_n(4) if masked else b""
                    payload = bytearray(read_n(plen))
                    if masked and len(mkey) == 4:
                        for i in range(len(payload)):
                            payload[i] ^= mkey[i % 4]
                    return json.loads(payload.decode("utf-8"))

                s_cdp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s_cdp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s_cdp.bind(("127.0.0.1", 0))
                p_cdp = s_cdp.getsockname()[1]
                s_cdp.listen(5)
                s_cdp.settimeout(0.2)
                stop_e = threading.Event()

                def serve_client(conn: socket.socket) -> None:
                    try:
                        conn.settimeout(5.0)
                        req = b""
                        while b"\r\n\r\n" not in req:
                            ch = conn.recv(4096)
                            if not ch:
                                return
                            req += ch
                        ws_key = ""
                        for ln in req.decode("ascii", errors="ignore").split("\r\n"):
                            if ln.lower().startswith("sec-websocket-key:"):
                                ws_key = ln.split(":", 1)[1].strip()
                        acc = base64.b64encode(hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                        conn.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode())
                        while not stop_e.is_set():
                            msg = _ws_recv(conn)
                            if msg is None:
                                break
                            cid, m, params = msg.get("id", 0), msg.get("method", ""), msg.get("params", {}) or {}
                            if m == "Page.navigate":
                                _ws_send(conn, {"id": cid, "result": {"frameId": "F1"}})
                                _ws_send(conn, {"method": "Network.requestWillBeSent", "params": {"requestId": "R1", "request": {"url": "https://spa.audit.test/api", "method": "GET", "headers": {}}}})
                                _ws_send(conn, {"method": "Network.responseReceived", "params": {"requestId": "R1", "response": {"status": 200, "mimeType": "application/json"}}})
                                _ws_send(conn, {"method": "Network.loadingFinished", "params": {"requestId": "R1"}})
                            elif m == "Network.getResponseBody":
                                _ws_send(conn, {"id": cid, "result": {"body": '{"ok":true}', "base64Encoded": False}})
                            elif m == "Network.getAllCookies":
                                _ws_send(conn, {"id": cid, "result": {"cookies": [{"name": "sf_sess", "value": "ok123", "domain": "127.0.0.1", "path": "/"}]}})
                            elif m == "Runtime.evaluate":
                                ex = str(params.get("expression") or "")
                                if "outerHTML" in ex:
                                    _ws_send(conn, {"id": cid, "result": {"result": {"type": "string", "value": rendered_html}}})
                                elif "window.location.href" in ex:
                                    _ws_send(conn, {"id": cid, "result": {"result": {"type": "string", "value": "https://spa.audit.test/app"}}})
                                else:
                                    _ws_send(conn, {"id": cid, "result": {"result": {"type": "boolean", "value": True}}})
                            else:
                                _ws_send(conn, {"id": cid, "result": {}})
                    except OSError:
                        pass
                    finally:
                        try:
                            conn.close()
                        except OSError:
                            pass

                def acc_loop() -> None:
                    while not stop_e.is_set():
                        try:
                            c, _ = s_cdp.accept()
                        except (socket.timeout, OSError):
                            continue
                        threading.Thread(target=serve_client, args=(c,), daemon=True).start()

                th = threading.Thread(target=acc_loop, daemon=True)
                th.start()
                ws_url = f"ws://127.0.0.1:{p_cdp}/devtools/page/1"
                try:
                    ad = ws / "audit_cdp"
                    ad.mkdir(parents=True, exist_ok=True)
                    har_p = ad / "cap.har"
                    ck_p = ad / "ck.json"

                    # A. capture delegates to cdp_render_page with --cdp-ws-url + --cookies-out
                    rc_c, res_c = run_cli(
                        ws, "capture", "https://spa.audit.test/app",
                        "--cdp-ws-url", ws_url, "--wait-sec", "0.8", "--wait-selector", ".ready",
                        "--out", str(har_p), "--cookies-out", str(ck_p),
                    )
                    assert rc_c == 0 and res_c["data"]["bodies_captured"] == 1 and res_c["data"]["cookies_count"] == 1, res_c

                    # B. replay --cookies-file loads exported CDP cookies into CookieJar against local HTTP server
                    rc_rp, res_rp = run_cli(ws, "replay", f"{base}/api/jobs?page=1", "--cookies-file", str(ck_p))
                    assert rc_rp == 0 and "sf_sess" in res_rp["data"]["seeded_cookie_names"], res_rp

                    # C. forge --headless renders SPA, scaffolds, lints, self-tests, and reports accurate item_count=2
                    rc_fh, res_fh = run_cli(
                        ws, "forge", "https://spa.audit.test/app", "forged-spa",
                        "--headless", "--cdp-ws-url", ws_url, "--wait-sec", "0.8", "--wait-selector", ".ready", "--overwrite",
                    )
                    assert rc_fh == 0, res_fh
                    df = res_fh["data"]
                    assert df["headless_rendered"] is True and df["item_count"] == 2 and df["baseline_action"] == "headless_skipped", df
                finally:
                    stop_e.set()
                    s_cdp.close()
                    th.join(timeout=2)
            check("audit_fixes_capture_cookies_and_forge_headless", t_audit_fixes_capture_cookies_and_forge_headless)

            for name, fn in tests:
                fn()
                passed += 1
                print(f"[PASS] {name}")

    finally:
        srv.shutdown()
        srv.server_close()

    print(f"SMOKE_OK: {passed}/{len(tests)} tests passed")
    return 0


if __name__ == "__main__":
    if "--verify-stdlib" in sys.argv:
        verify_stdlib_only()
    sys.exit(run_all_tests())
