# Extractor Contract (v3.0 — Standalone Declarative Pure Stdlib Python 3)

Run `python3 scripts/scraper_engine.py forge <url> <slug>` or `scaffold <slug> ...` to generate `scrapers/<slug>/extract.py`. Every forged `extract.py` is **100% standalone** (zero imports from `scraper_engine.py`, zero third-party packages; verified via `lint --strict`).

## Mandatory CLI Flags

- `--out <path>` — Output file path (default: `data.jsonl`).
- `--format jsonl|csv|sqlite|md` — Serialization format (`sqlite` upserts into `records(...)`; `md` supports `--md-style table|sections` with pipe/newline escaping and YAML frontmatter).
- `--limit <int>` — Maximum records to extract (`0` = no limit).
- `--resume` — Load seen `DEDUP_KEY`s (from JSONL, CSV, SQLite, or Markdown) and pass `seen_keys` into `extract_records()` for **watermark early-stop** pagination.
- `--stream` — Flush each page to JSONL immediately as it arrives for crash resilience on large scrapes.
- `--use-etag` — Persist `ETag`/`Last-Modified` in `.etag.json`, send conditional headers, and return `{"not_modified": true}` on HTTP `304`.
- `--track-changes` — Persist per-`DEDUP_KEY` hashes & records in `.state.json`, writing only `added`/`updated` records.
- `--emit-deltas <path>` — Append structured `{"event":"added|updated|removed","key":...,"before":...,"after":...}` JSONL events.
- `--stdout-json`, `--delay <float>`, `--save-cache <dir>`, `--from-cache <dir>`, `--from-file <snapshot>`, `--self-test`.

## Unified Exit Codes

- `0` (`PASS`) — Validated and completed cleanly.
- `1` (`DRIFT`) — `0` records, parse/schema error, HTTP `404`, `>20%` missing `REQUIRED_FIELDS`, error-only HTTP 200 JSON, or `>1%` `\ufffd` encoding corruption.
- `2` (`BLOCKED`) — HTTP `401`/`403`/`429` (after optional `<=30s` `Retry-After` polite retry), WAF/CAPTCHA marker, or unexpected login redirect.
- `3` (`UNREACHABLE`) — DNS/connection error, timeout, or HTTP `5xx` after 1 retry.
- `4` (`CONFIG_ERROR`) — Invalid args, missing `${ENV_VAR}` header secret, or active non-blocking `fcntl.flock` run lock.

## Built-In v3.0 Declarative `schema.json` Features

1. **Modes:** `source_type` = `json` (GET/POST + `post_body_template` + `seed_url`), `hydration`, `rss`, or `html`.
2. **Auth Headers:** `"headers": {"X-Api-Key": "${MY_API_KEY}"}` expanded from `os.environ` at runtime (fails `EXIT 4` if unset).
3. **Field Transforms:** `"transforms": {"title": ["strip_html", "trim"], "price": "to_float"}` (`strip_html`, `trim`, `lower`, `upper`, `to_float`, `to_int`, `prefix:<str>`, `regex:<pat>`, `default:<val>`).
4. **2-Stage Detail Fan-Out:** `"detail": {"url_field": "url", "source_type": "json|hydration|html", "fields": {...}, "transforms": {...}, "workers": 4}` via stdlib `ThreadPoolExecutor`.
5. **Pagination & Fallbacks:** `page`, `offset`, `cursor`, `next_url` (relative URLs resolved via `urljoin`), `none`, plus `field_fallbacks` and `url_base` (defaults to `START_URL`).
