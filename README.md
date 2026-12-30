<div align="center">
  <h1>scraper-forge</h1>
  <h3>Compile any public website into a zero-token, self-healing Python scraper in one command.</h3>
  <p><strong>Zero <code>pip install</code>. Zero Playwright. Zero LLM tokens per scheduled run.</strong><br />
  Pure Python 3 standard library reverse-engineering, built-in stdlib CDP headless browser control, closed-loop schema repair, and four production output sinks.</p>
  <p>
    <a href="#why-scraper-forge"><img src="https://img.shields.io/badge/Python_3-Stdlib_Only-10B981?style=for-the-badge&logo=python&logoColor=white" alt="Python 3 Stdlib Only" /></a>
    <a href="#why-scraper-forge"><img src="https://img.shields.io/badge/Dependencies-0-0F172A?style=for-the-badge" alt="Zero Dependencies" /></a>
    <a href="#zero-pip-stdlib-cdp-headless-browser"><img src="https://img.shields.io/badge/Headless_Browser-Stdlib_CDP-38BDF8?style=for-the-badge" alt="Stdlib CDP Headless Browser" /></a>
    <a href="#cli-reference"><img src="https://img.shields.io/badge/CLI-18_Subcommands-F59E0B?style=for-the-badge" alt="18 CLI Subcommands" /></a>
    <a href="#verification--testing"><img src="https://img.shields.io/badge/Offline_Tests-22%2F22_Passing-10B981?style=for-the-badge" alt="22 of 22 Offline Tests Passing" /></a>
  </p>
  <p>
    <a href="#quick-start"><strong>Quick Start</strong></a> &middot;
    <a href="#zero-pip-stdlib-cdp-headless-browser"><strong>Headless CDP</strong></a> &middot;
    <a href="#using-with-ai-agents--llms"><strong>AI Agents</strong></a> &middot;
    <a href="#see-it-in-action"><strong>Live Demos</strong></a> &middot;
    <a href="#how-it-works"><strong>Architecture</strong></a> &middot;
    <a href="#output-sinks"><strong>Sinks</strong></a> &middot;
    <a href="#cli-reference"><strong>CLI Reference</strong></a>
  </p>
  <p>
    <a href="assets/scraper-forge-intro.mp4">
      <img src="assets/scraper-forge-intro.gif" alt="scraper-forge 32-second 1080p60 cinema launch film preview" width="860" />
    </a>
  </p>
  <p>
    <a href="assets/scraper-forge-intro.mp4"><strong>&#9654; Watch the 32s 1080p60 Cinema Launch Film (MP4 with studio voiceover)</strong></a>
  </p>
</div>

<br />

| `0` External Packages | `0` LLM Tokens / Run | `18` CLI Subcommands | `22 / 22` Offline Tests |
| :---: | :---: | :---: | :---: |
| AST-verified `sys.stdlib_module_names` | Standalone `extract.py` at runtime | Probe, render, forge, repair, fleet | Zero-network CI + mock CDP suite |

<br />

## Why scraper-forge

Most scrapers either break silently when an upstream API renames a field, or burn compute and money running heavy browser stacks and LLM prompts on every scheduled job. `scraper-forge` separates **one-time reverse-engineering** from **zero-token deterministic execution**:

| Capability | Typical Browser / LLM Scraper | `scraper-forge` |
| :--- | :--- | :--- |
| **Dependencies & footprint** | 400+ MB Playwright/Selenium + `pip` tree | **0 external packages** (pure Python 3 stdlib) |
| **JS-rendered SPAs** | Full browser required on every run | **Built-in stdlib CDP browser** (`render`, `probe --headless`, `forge --headless`) + Tier 1 cookie downgrade |
| **Recurring LLM cost** | Re-prompts an LLM on every page | **0 LLM tokens** at runtime via standalone `extract.py` |
| **Upstream schema drift** | Fails silently or writes empty columns | **Closed-loop `repair --apply`** auto-patches `schema.json` and rolls back on failure |
| **Incremental jobs** | Re-downloads full dataset each run | **`--resume` watermark + `ETag 304` + `--stream` + `--emit-deltas`** |
| **Restricted AI sandboxes** | Dead on arrival without shell egress | **100% offline `--from-file`** across `probe`, `forge`, and `extract.py` |
| **Output sinks** | Ad-hoc CSV or print dumps | **`jsonl`, `csv`, `sqlite` (upsert), and `md` (`table` / `sections`)** |

<br />

<table>
  <tr>
    <td width="33%" valign="top">
      <strong>&#9889; One-Shot <code>forge</code></strong><br />
      Point at any URL, JS SPA (<code>--headless</code>), or local snapshot (<code>--from-file</code>). Probes APIs, hydration, RSS, JS chunks, and sitemaps, compiles a standalone bundle, lints strictly, and locks a baseline.
    </td>
    <td width="33%" valign="top">
      <strong>&#127760; Zero-<code>pip</code> Stdlib CDP Browser</strong><br />
      Drives system Chrome, Chromium, or Edge directly over RFC 6455 WebSockets with <code>--wait-selector</code>, <code>--click-selector</code>, <code>--scroll-rounds</code>, <code>--har-out</code>, and <code>--cookies-out</code>.
    </td>
    <td width="33%" valign="top">
      <strong>&#128260; Closed-Loop Self-Healing</strong><br />
      Catches drift (<code>EXIT 1</code>), ranks renamed keys against live payloads, snapshots <code>schema.json.bak</code>, patches and verifies offline + live, and auto-rolls back if checks fail.
    </td>
  </tr>
  <tr>
    <td width="33%" valign="top">
      <strong>&#128736; Zero-Code <code>schema.json</code></strong><br />
      Configure extractors, <code>${ENV_VAR}</code> auth headers, 9 field transforms, 4 pagination modes, and concurrent 2-stage detail fan-out declaratively without editing Python.
    </td>
    <td width="33%" valign="top">
      <strong>&#128230; 4 Production Sinks</strong><br />
      Stream to <code>jsonl</code>, append RFC 4180 <code>csv</code>, upsert into <code>sqlite</code> with timestamps, or emit LLM/Obsidian-ready <code>md</code> tables and cards.
    </td>
    <td width="33%" valign="top">
      <strong>&#128202; Fleet Ops &amp; Offline Sandbox</strong><br />
      Run your registry in parallel with <code>run-all</code>, track pass streaks via <code>health</code>, fire <code>--webhook</code> alerts, or build offline with <code>--from-file</code> and <code>ingest-har</code>.
    </td>
  </tr>
</table>

<br />

## How It Works

```mermaid
flowchart LR
    A["Target URL · JS SPA (--headless)<br/>or Local Snapshot (--from-file)"] --> B["probe / render / forge<br/>JSON · Hydration · JS Mining · Stdlib CDP"]
    B -->|"Optional Tier 2 -> Tier 1"| B2["cookies.json + HAR<br/>replay --cookies-file"]
    B2 --> C["Standalone Bundle<br/>schema.json + extract.py"]
    B --> C
    C --> D["lint --strict &<br/>--self-test"]
    D --> E["Zero-Token Execution<br/>JSONL · CSV · SQLite · Markdown"]
    E -->|"EXIT 0 (PASS)"| F["Outputs + Fleet Ledger<br/>outputs/.runs.jsonl"]
    E -->|"EXIT 1 (DRIFT)"| G["repair --apply<br/>Match Key · Patch · Verify"]
    G -->|"Verified"| E
    G -->|"Failed"| H["Auto-Rollback<br/>from schema.json.bak"]
```

<br />

## Quick Start

### 1. Forge a Scraper in One Command

```bash
# Public JSON API, RSS, HTML, or hydration site
python3 scripts/scraper_engine.py forge https://target.example/api/jobs jobs --limit 10

# JavaScript-rendered SPA (drives system Chrome/Edge via stdlib CDP)
python3 scripts/scraper_engine.py forge https://spa.example/listings spa-jobs \
  --headless --wait-selector ".listing-card"
```

### 2. Run at Zero LLM Token Cost

```bash
# Incremental SQLite database with ETag 304 and structured delta log
python3 scrapers/jobs/extract.py \
  --resume --use-etag --track-changes \
  --emit-deltas outputs/jobs/deltas.jsonl \
  --format sqlite --out outputs/jobs/data.db

# Markdown table or cards ready for GitHub, Obsidian, or RAG pipelines
python3 scrapers/jobs/extract.py --format md --md-style table --out outputs/jobs/data.md --resume
python3 scrapers/jobs/extract.py --format md --md-style sections --out outputs/jobs/report.md --limit 50
```

<br />

## Zero-`pip` Stdlib CDP Headless Browser

When a site requires JavaScript execution, button clicks, or infinite scrolling, `scraper-forge` needs **zero Playwright or Selenium installs**. It auto-discovers your system Chrome, Chromium, Edge, or Brave binary (`SCRAPER_CHROME_BIN`, Linux/macOS `PATH`, macOS `.app` bundles, and Windows Program Files), launches an ephemeral `--headless=new` session with guaranteed temp-profile cleanup, and speaks Chrome DevTools Protocol over pure-stdlib RFC 6455 WebSockets:

```bash
# 1. Probe a JS SPA directly through headless CDP
python3 scripts/scraper_engine.py probe https://spa.example \
  --headless --wait-selector ".item-card" --scroll-rounds 2

# 2. Render full DOM + capture XHR HAR + export browser cookies in one command
python3 scripts/scraper_engine.py render https://spa.example \
  --wait-selector ".item-card" --click-selector ".load-more" --scroll-rounds 3 \
  --out .cache/rendered.html --har-out .cache/captured.har --cookies-out .cache/cookies.json

# 3. Downgrade to fast Tier 1 HTTP using exported browser cookies
python3 scripts/scraper_engine.py replay https://spa.example/api/items \
  --cookies-file .cache/cookies.json --minimize-headers
```

You can also attach directly to an already-running browser or remote debugging target via `--cdp-ws-url ws://127.0.0.1:9222/devtools/page/...`. If no browser binary is installed and no `--cdp-ws-url` is provided, `scraper-forge` fails fast with `EXIT 4` (`CONFIG_ERROR`) and guides you to `--from-file` or `ingest-har`.

<br />

## See It in Action

### 1. One-Shot Website to Verified Scraper Bundle

Probe hidden JSON APIs, mine same-origin JS bundles, scaffold `schema.json` + `extract.py`, lint strictly against `sys.stdlib_module_names`, and lock your baseline in a single command.

<p align="center"><img src="assets/demos/one-shot-forge.gif" alt="One-shot forge pipeline demo" width="780" /></p>

```bash
python3 scripts/scraper_engine.py forge https://target.example jobs --limit 10 --delay 1.0
```

---

### 2. Closed-Loop Self-Healing Auto-Repair

When an upstream API renames `title` to `jobTitle`, `check` exits with `1` (`DRIFT`). `repair --apply` ranks live key candidates, snapshots `schema.json.bak`, patches `schema.json`, verifies offline + live, and rolls back automatically if anything fails.

<p align="center"><img src="assets/demos/closed-loop-repair.gif" alt="Closed-loop self-healing auto-repair demo" width="780" /></p>

```bash
python3 scripts/scraper_engine.py repair jobs --apply --min-confidence 0.70
# Revert cleanly at any time:
python3 scripts/scraper_engine.py rollback jobs
```

---

### 3. Production Fleet & Real-Time Health Telemetry

Execute all registered bundles in parallel with `run-all`, track pass rates and failure streaks via `health`, and trigger `--webhook` alerts on `DRIFT` or `BLOCKED` events.

<p align="center"><img src="assets/demos/fleet-runtime.gif" alt="Fleet run-all and health telemetry demo" width="780" /></p>

```bash
python3 scripts/scraper_engine.py run-all --parallel 4 --resume --use-etag --webhook "$ALERT_WEBHOOK_URL"
python3 scripts/scraper_engine.py health
```

<br />

## Using with AI Agents & LLMs

`scraper-forge` ships with a self-contained [`SKILL.md`](SKILL.md) agent contract, compact single-line JSON `stdout`, and a deterministic 5-state exit code ladder (`0/1/2/3/4`) so any AI coding agent or LLM with a shell sandbox can operate it reliably.

### 1. Connect the Skill to Your Agent

| Environment | How to Attach |
| :--- | :--- |
| **Claude Code / Gemini CLI / Agent Skills** | Copy `scraper-forge/` into your skills directory (for example, `.claude/skills/scraper-forge` or `skills/scraper-forge`). The agent auto-discovers `SKILL.md`. |
| **Gemini / ChatGPT / Claude Sandbox** | Upload `scraper-forge-github.zip` (or the folder) into chat and instruct the model to follow `SKILL.md`. |
| **Cursor / Windsurf / Cline / Codex** | Add `scraper-forge/` to your repo and reference `@scraper-forge/SKILL.md` in your prompt or project rules. |
| **Zero-Token Handoff (Post-Forge)** | Share only `exports/<site-slug>-shareable.zip`. Any LLM or cron runner executes `extract.py` directly without installing `scraper-forge`. |

### 2. Copy-Paste Prompts

> **Forge a new scraper in one shot:**<br />
> `Use scraper-forge/SKILL.md to forge a repeatable scraper for https://target.example/jobs, run lint --strict and self-test, export the results with --format md --md-style table, and package the shareable zip.`

> **Reverse-engineer a JS-rendered SPA with headless CDP:**<br />
> `This site is a client-side SPA. Use scraper-forge/SKILL.md to run render with --wait-selector ".item-card" --har-out and --cookies-out, inspect the redacted HAR via ingest-har, verify Tier 1 downgrade with replay --cookies-file, and forge the standalone bundle.`

> **Build offline inside a restricted AI sandbox:**<br />
> `Shell egress is blocked here. Follow the Restricted AI Sandbox Fallback in scraper-forge/SKILL.md using this uploaded snapshot.html (or raw.har), run forge --from-file offline, lint strictly, and return the zip bundle for me to run locally.`

> **Self-heal a broken scraper:**<br />
> `My jobs scraper exited with code 1 (DRIFT). Follow Repair Mode in scraper-forge/SKILL.md, run repair jobs --apply, verify it passes, and tell me which field was renamed.`

> **Run a scheduled fleet & check health:**<br />
> `Use scraper-forge to run-all --parallel 4 --resume --use-etag --format sqlite, then summarize the health report and flag any failing sites.`

<br />

## Restricted AI Sandbox Mode

Running inside a locked-down AI sandbox where shell egress is policy-blocked? `scraper-forge` works **100% offline** using a browser-fetched snapshot or exported HAR:

```bash
# 1. Analyze a local HTML/JSON/XML snapshot with zero network calls (mines inline scripts too)
python3 scripts/scraper_engine.py probe https://target.example/page --from-file ./snapshot.html --mine-js

# 2. Or forge, lint, and self-test the entire bundle end-to-end offline
python3 scripts/scraper_engine.py forge https://target.example/page my-site --from-file ./snapshot.html

# 3. Run the generated extractor offline against the snapshot
python3 scrapers/my-site/extract.py --from-file ./snapshot.html --format md --out data.md

# 4. Or redact secrets from a browser HAR export before LLM inspection
python3 scripts/scraper_engine.py ingest-har ./raw.har
```

<br />

## Output Sinks

Every forged `extract.py` and `run-all` fleet run supports four native zero-dependency sinks, all readable by `export-sources` for downstream provenance tracking:

| Format | Flag | Best For | Built-In Capabilities |
| :--- | :--- | :--- | :--- |
| **JSONL** | `--format jsonl` | Streaming pipelines & data lakes | `--stream` per-page crash-safe flush, `--resume` dedup |
| **CSV** | `--format csv` | Spreadsheets & BI tools | RFC 4180 header alignment, incremental append |
| **SQLite** | `--format sqlite` | Local recurring databases | Primary-key upserts with `first_seen_at`, `last_seen_at`, `updated_at` |
| **Markdown** | `--format md` | Docs, Obsidian, LLM/RAG context | `--md-style table` (pipe/newline escaped) or `sections` (YAML frontmatter + `##` cards), `--resume` dedup |

<details>
<summary><strong>Preview: Declarative <code>schema.json</code> (Zero-Code-Edit Runtime)</strong></summary>

```json
{
  "source_type": "json",
  "items_path": "data.items",
  "headers": {
    "Authorization": "Bearer ${API_TOKEN}"
  },
  "fields": {
    "id": "id",
    "title": "jobTitle",
    "price": "salary.max",
    "url": "slug"
  },
  "transforms": {
    "title": ["strip_html", "trim"],
    "price": "to_float",
    "url": "prefix:https://target.example/jobs/",
    "notes": "default:N/A"
  },
  "pagination": {
    "type": "page",
    "param": "page",
    "start": 1,
    "max_pages": 10
  },
  "detail": {
    "url_field": "url",
    "source_type": "json",
    "fields": { "description": "body" },
    "workers": 4
  }
}
```

Supported transform operators: `strip_html`, `trim`, `lower`, `upper`, `to_int`, `to_float`, `prefix:<str>`, `regex:<pat>`, `default:<val>`.

</details>

<details>
<summary><strong>Preview: Markdown Output (<code>--md-style table</code> &amp; <code>--md-style sections</code>)</strong></summary>

**Table mode (`--format md --md-style table`):**
```markdown
| id | title | price | region |
| --- | --- | --- | --- |
| 101 | Senior Backend \| Python | 180000 | Hong Kong |
| 102 | Data Engineer<br>Remote | 165000 | Singapore |
```

**Sections mode (`--format md --md-style sections`):**
```markdown
---
site: jobs
dedup_key: id
---

## Senior Backend | Python

- **id**: 101
- **price**: 180000
- **region**: Hong Kong
```

</details>

<br />

## Unified Exit Code Contract

Both `scraper_engine.py` and every generated `extract.py` follow one deterministic exit contract for CI, cron, and agent orchestration:

| Exit | Status | Meaning & Automated Action |
| :---: | :--- | :--- |
| `0` | `PASS` | Extraction and schema invariants passed; safe for downstream ingestion. |
| `1` | `DRIFT` | Upstream schema changed (`field_gone`, null-rate drop, `0` records); trigger `repair <slug> --apply`. |
| `2` | `BLOCKED` | WAF / CAPTCHA / `401` / `403` / `429` block; inspect headers or switch to CDP `render` / `capture`. |
| `3` | `UNREACHABLE` | DNS, timeout, or `5xx` upstream outage; transient error, retry on next schedule. |
| `4` | `CONFIG_ERROR` | Invalid `schema.json`, missing `${ENV_VAR}`, missing Chromium binary/snapshot, or active run lock. |

<br />

## CLI Reference

Every subcommand emits compact single-line JSON on `stdout` by default (`--pretty` opt-in).

<details open>
<summary><strong>Discovery, Headless CDP &amp; Reverse-Engineering (6 commands)</strong></summary>

| Subcommand | Purpose |
| :--- | :--- |
| `forge <url> <slug>` | End-to-end one-shot pipeline: `probe` -> `scaffold` -> `lint --strict` -> `--self-test` -> `check` (supports `--headless` and `--from-file`). |
| `probe <url>` | Detect JSON APIs, hydration payloads, RSS/Atom, HTML, static JS endpoints (`--mine-js`), `sitemap.xml` (`--sitemap`), headless JS rendering (`--headless`), or local snapshots (`--from-file`). |
| `render <url>` | Zero-`pip` stdlib CDP headless browser controller: renders DOM, clicks/scrolls/waits, and optionally exports XHR HAR (`--har-out`) and cookies (`--cookies-out`). |
| `capture <url>` | Zero-dependency RFC 6455 WebSocket CDP XHR capture with `Network.getResponseBody`, `--scroll-rounds`, `--click-selector`, `--cookies-out`, and `--cdp-ws-url`. |
| `ingest-har <file>` | Parse browser HAR files and redact cookies, tokens, and secrets before analysis. |
| `replay <endpoint>` | Replay GET/POST requests with `CookieJar` persistence (`--seed-url` or `--cookies-file`) and minimal required header minimization. |

</details>

<details>
<summary><strong>Authoring, Packaging &amp; QA (5 commands)</strong></summary>

| Subcommand | Purpose |
| :--- | :--- |
| `scaffold <slug>` | Generate a zero-code-edit declarative scraper bundle (`schema.json`, `extract.py`, `SKILL.md`, `manifest.json`). |
| `lint <slug>` | Audit AST stdlib-only compliance, `schema.json` contract, placeholder strings, and secret hygiene (`--strict`). |
| `verify-pagination <slug>` | Verify multi-page traversal (`page`, `offset`, `cursor`, `next_url`), deduplication, and termination bounds. |
| `check <slug>` | Run live health, schema non-null rates, and record-count bounds against the unified exit contract. |
| `package <slug>` | Bundle a verified scraper into a clean, portable archive ready for cron or CI. |

</details>

<details>
<summary><strong>Self-Healing &amp; Fleet Operations (7 commands)</strong></summary>

| Subcommand | Purpose |
| :--- | :--- |
| `repair-prep <slug>` | Diagnose `field_gone` / schema drift and rank live candidate key remappings. |
| `repair <slug>` | Closed-loop repair: diagnose -> backup `schema.json.bak` -> patch -> `--self-test` -> live `check` -> auto-rollback on failure. |
| `rollback <slug>` | Restore `schema.json` from its verified `.bak` snapshot. |
| `run-all` | Execute registered bundles in parallel (`jsonl`, `csv`, `sqlite`, or `md`), log telemetry to `outputs/.runs.jsonl`, and fire `--webhook` alerts. |
| `health` | Summarize per-scraper pass rates, last status, latency, and consecutive failure counts from the run ledger. |
| `purge [slug]` | Clean transient state, cache, and lock files while preserving schema and fixtures. |
| `export-sources <slug>` | Export verified provenance from JSONL, CSV, SQLite, or Markdown outputs to `.guard/sources.jsonl`. |

</details>

<br />

## Verification & Testing

Run the complete 22-test offline smoke suite and AST stdlib-only compliance check (zero network calls):

```bash
python3 tests/test_smoke.py --verify-stdlib
```

Covers all 18 subcommands, zero-`pip` stdlib CDP headless rendering (`render`, `capture`, `probe --headless`, `forge --headless`, `replay --cookies-file`, and missing-browser `EXIT 4` fast-fail), declarative extractors, pagination strategies, watermark/ETag/SQLite/Markdown persistence, offline `--from-file` probing and forging, closed-loop auto-repair + rollback, fleet ledger + webhook payloads, multi-sink `export-sources`, and strict standard-library-only imports.

<details>
<summary><strong>Repository Layout</strong></summary>

```text
scraper-forge/
├── SKILL.md                          # Agent workflow & execution contract
├── README.md                         # Project documentation & visual demos
├── assets/
│   ├── scraper-forge-intro.mp4       # 32s 1080p60 cinema launch film with voiceover
│   ├── scraper-forge-intro.gif       # Inline launch film preview
│   └── demos/
│       ├── one-shot-forge.gif        # One-shot forge walkthrough
│       ├── closed-loop-repair.gif    # Closed-loop auto-repair & rollback
│       └── fleet-runtime.gif         # Fleet run-all & health telemetry
├── scripts/
│   └── scraper_engine.py             # Zero-dependency stdlib CLI engine (18 subcommands)
├── references/
│   ├── discovery_ladder.md           # Endpoint discovery & headless CDP playbook
│   ├── extractor_template.md         # Declarative schema.json & extractor patterns
│   └── bundle_template.md            # Repeating-job bundle structure & conventions
└── tests/
    └── test_smoke.py                 # 22-test offline smoke suite & AST stdlib verifier
```

</details>

<br />

<p align="center"><sub>Open-source by <a href="https://github.com/kentKH245"><strong>@kentKH245</strong></a> &middot; Pure Python 3 Standard Library</sub></p>
