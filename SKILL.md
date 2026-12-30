---
name: scraper-forge
description: Zero-dependency stdlib Python 3 web reverse-engineering and repeatable scraper CLI skill backed by scripts/scraper_engine.py (18 subcommands) and offline tests/test_smoke.py (22 tests). Use when asked to forge a website in one shot, reverse-engineer or probe (including JS endpoint mining, sitemap.xml, and offline --from-file sandbox mode), replay, render/capture (zero-pip stdlib CDP headless browser controller with DOM render, click/scroll/wait, cookies & HAR capture), scaffold declarative zero-code-edit bundles (with ${ENV_VAR} headers, field transforms & 2-stage detail fan-out), output to JSONL/CSV/SQLite/Markdown (--format md), auto-repair schema renames, monitor fleet health/webhooks, or package repeatable scrapers without pip dependencies.
---
# scraper-forge

Zero-dependency web reverse-engineering and repeatable scraping engine (**v3.0**) backed by a stdlib Python 3 CLI (`scripts/scraper_engine.py`, 18 `--json` subcommands) and offline smoke suite (`tests/test_smoke.py`, 22 tests). Explore a site once—or compile it in a single **`forge`** command—into a **100% standalone stdlib Python 3 Skill Bundle**, run repeatable batch jobs at **zero LLM token cost** (JSONL, CSV, SQLite, or Markdown), auto-heal field renames, track fleet health, and export clean shareable archives.

## When to Use

- Repeatable or bulk data extraction from one or more websites (jobs, announcements, listings, prices, filings, tenders).
- One-shot compiling of a URL into a verified, baseline-locked scraper (`forge <url> <slug>`).
- Discovering internal JSON/GraphQL/POST APIs, mining same-origin JS chunks (`probe --mine-js`), parsing `sitemap.xml` (`probe --sitemap`), extracting hydration JSON (`__NEXT_DATA__`), RSS, or reducing HAR/CDP captures with pre-LLM secret redaction.
- Running scheduled/repeating jobs with watermark early-stop pagination, `--use-etag` (HTTP `304`), `--stream` per-page flush, `--format sqlite` upserts, `--track-changes` + `--emit-deltas <path>`, polite `429 Retry-After` backoff, non-blocking `fcntl.flock` locks, fleet `health` tracking, and webhook alerting.
- Exporting scraped datasets into `.guard/sources.jsonl` for `harness-guard`, `audit-forge`, `research-forge`, and `brief-forge`.
- Do not use for one-off factual lookups where a quick web read suffices.

## Unified Exit Codes (`scraper_engine.py` & Generated `extract.py`)

- `0` (`PASS`): Completed cleanly; all checks/gates passed.
- `1` (`DRIFT`): Schema/parse failure, baseline drift finding, pagination truncation, `lint` failure, or `0` records. Enter Repair Mode.
- `2` (`BLOCKED`): HTTP `401`/`403`/`429` (after optional `<=30s` `Retry-After`), WAF/CAPTCHA marker, or unexpected login redirect. Fail fast; never auto-retry.
- `3` (`UNREACHABLE`): DNS/connection error, timeout, or HTTP `5xx` after retry. Transient outage—do **not** trigger Repair Mode.
- `4` (`CONFIG_ERROR`): Invalid CLI args, missing bundle/binary/env var, unreadable config, or active `fcntl.flock` run lock.

## Workspace Layout

- `skills/scraper-forge/` — Meta-skill (`SKILL.md`, `scripts/scraper_engine.py`, `tests/test_smoke.py`, `references/*.md`).
- `scrapers/<site-slug>/` — Standalone, zero-dependency Skill Bundle per website (indexed in `scrapers/registry.json`). Recipients never need `scraper_engine.py` installed.
- `outputs/<site-slug>/` — Local runtime outputs (`data.jsonl`, `data.csv`, `data.db`, `data.md`, `deltas.jsonl`, `.baseline.json`, `.state.json`, `.etag.json`, `*.lock`) plus fleet ledger `outputs/.runs.jsonl`. Gitignored and never shared.
- `exports/` — Lint-gated clean `.zip` archives produced by `package`.

## Core CLI Workflow (Let `S="python3 scripts/scraper_engine.py"`)

All commands emit compact single-line JSON on `stdout` by default (`--pretty` opt-in; `--workspace <dir>` selects workspace root).

### 1. Forge Mode (One-Shot or Step-by-Step)

- **One-Shot Fast Path (Recommended for Tier 0/1 JSON/RSS/Hydration/JS-mined APIs):**
  ```bash
  $S forge <url> <site-slug> --limit 10 --delay 1.0
  ```
  Automatically probes the URL (with JS-bundle endpoint mining fallback), infers `source_type`, `items_path`, `dedup_key`, `>=90%`-filled `required_fields`, and page-2 pagination, then runs `scaffold` -> `lint --strict` -> `--self-test` -> `check` (locks initial `.baseline.json`).

- **Manual / Tier 2 HAR & CDP Path (Complex SPAs, POST/CookieJar, or Custom Detail Fan-Out):**
  1. `$S probe <url> --mine-js --sitemap --save-cache .cache/probe`
  2. If `recommended_tier == "tier2-browser"`: use the zero-pip stdlib CDP headless browser via `$S probe <url> --headless --wait-selector ".item" --scroll-rounds 2` or `$S render <url> --out .cache/rendered.html --har-out .cache/capture.har --cookies-out .cache/cookies.json --click-selector ".load-more"` (or `$S capture <url>` / Chrome DevTools `.har`), then `$S ingest-har <file.har> --allowed-origins <origins>` and `$S replay <endpoint> --method POST --seed-url <landing> [--cookies-file .cache/cookies.json] --body '<json>' --minimize-headers`.
  3. `$S scaffold <site-slug> --site <domain> --url <url> --source-type json --items-path data --pagination '{"type":"page","param":"page","start":1}' --fallbacks '{"url":"https://<domain>/item/{id}"}' --headers '{"X-Api-Key":"${MY_KEY}"}' --transforms '{"title":["strip_html","trim"],"price":"to_float"}' --detail '{"url_field":"url","source_type":"json","fields":{"desc":"description"},"workers":4}'`
  4. Verify gates: `$S lint <site-slug> --strict`, `python3 scrapers/<site-slug>/extract.py --self-test`, `$S verify-pagination <site-slug>`, `$S check <site-slug>`.

### 2. Run Mode & Fleet Observability (Zero LLM Tokens)

```bash
# Single site: watermark early-stop + ETag/304 + streaming page flush
python3 scrapers/<site-slug>/extract.py --out outputs/<site-slug>/data.jsonl --resume --use-etag --stream

# Single site: local SQLite upsert database (first_seen_at / last_seen_at / updated_at)
python3 scrapers/<site-slug>/extract.py --out outputs/<site-slug>/data.db --format sqlite

# Single site: Markdown output (table or sections) with watermark resume
python3 scrapers/<site-slug>/extract.py --out outputs/<site-slug>/data.md --format md --md-style table --resume

# Parallel fleet run with delta streams, run ledger (.runs.jsonl), and DRIFT/BLOCKED webhook alerts
$S run-all --parallel 4 --resume --use-etag --emit-deltas --webhook https://hooks.example.com/alerts

# Fleet health report (uptime, pass rate, consecutive failure streaks, baseline item counts)
$S health
```

### 3. Closed-Loop Repair Mode (Triggered Only on `EXIT 1`)

1. **Auto-Patch & Verify:** `$S repair <site-slug> --apply --min-confidence 0.70` — backs up `.bak`, caches 1 live probe, matches disappeared baseline fields against new JSON keys, patches `schema.json`, verifies offline (`--from-cache`) + live (`--self-test` + `check`), and **automatically rolls back** from `.bak` if verification fails.
2. **Manual Escalation:** Use `$S repair-prep <site-slug>` for full stderr/diff inspection, or `$S rollback <site-slug>` to restore `.bak`.

### 4. Share, Purge & Forge-Stack Interop

- `$S package <site-slug>` — enforces `lint`, zips allowlisted bundle files to `exports/<site-slug>-shareable.zip`.
- `$S purge <site-slug>` — scrubs `.cache/`, `*.bak`, `*.har`, `.baseline.json`, `.state.json`, `.etag.json` (add `--include-outputs` to wipe `outputs/`).
- `$S export-sources <site-slug> --tier T1` — writes `.guard/sources.jsonl` for `harness-guard`, `audit-forge`, `research-forge`, and `brief-forge`.

## Built-In Resources

- `scripts/scraper_engine.py` — Zero-dependency stdlib Python 3 CLI (`probe`, `ingest-har`, `replay`, `capture`, `render`, `scaffold`, `forge`, `check`, `verify-pagination`, `lint`, `repair-prep`, `repair`, `rollback`, `run-all`, `health`, `package`, `purge`, `export-sources`).
- `tests/test_smoke.py` — Offline `ThreadingHTTPServer` smoke suite (`python3 tests/test_smoke.py --verify-stdlib`, 22 tests).
- `references/discovery_ladder.md` — Tiered probing, JS chunk mining, `sitemap.xml`, HAR/CDP capture, POST/CookieJar replay, and WAF/TLS ceiling.
- `references/extractor_template.md` — Standalone v3.0 declarative `extract.py` contract (headers, transforms, detail fan-out, SQLite, `--stream`, `429 Retry-After`).
- `references/bundle_template.md` — Forged bundle layout and `registry.json` schema.

### 5. Restricted AI Sandbox Fallback (When Shell Egress Is Blocked)

If an AI sandbox rejects live shell HTTP commands (`probe`, `forge`, `replay`) with a network or policy block:
1. **Do not retry** live shell fetches against that domain.
2. Obtain a snapshot of the page or API response via the managed browser tool or user upload (`.html`, `.json`, `.xml`, or `.har`).
3. Run `scraper_engine.py` **100% offline**:
   - `$S forge <url> <site-slug> --from-file <snapshot.html|json>` (end-to-end offline probe -> scaffold -> lint -> self-test), or `$S probe <url> --from-file <snapshot.html|json> --mine-js` / `$S ingest-har <file.har>`.
   - `$S scaffold <site-slug> ...` -> `$S lint <site-slug> --strict` -> `$S package <site-slug>`.
4. Deliver the clean `.zip` bundle to the user so they can run `python3 extract.py --format md ...` locally outside the sandbox.

## Gotchas & Hard Ceiling

- **Zero-dependency invariant:** Never add third-party imports to `scraper_engine.py` or Tier 1 `extract.py` bundles (`lint --strict` enforces `sys.stdlib_module_names`).
- **Fail fast on `EXIT 2` (`BLOCKED`):** Datacenter Python `urllib` cannot bypass TLS/JA3/HTTP2 bot managers (Cloudflare Bot Management, DataDome, Akamai, PerimeterX), interactive CAPTCHAs/2FA, or WASM request signing. Report `blocked_by` immediately.
- **Do not repair on `EXIT 3` (`UNREACHABLE`):** Transient DNS/timeout/5xx outages are not layout drift.
