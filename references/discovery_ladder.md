# Discovery Ladder (v3.0 — One-Shot `forge` & Tier 0 -> 1 -> 2 -> 3)

Use `scripts/scraper_engine.py` during Forge Mode to find the most stable, lowest-cost extraction path within a hard budget of **2 probes per tier**.

## Decision Order

```text
Fast Path: forge <url> <slug> [--from-file <snapshot.html|json>] [--headless]
  Runs probe (with JS-chunk fallback) -> infers source_type, items_path, dedup_key, >=90%-filled
  required_fields, and page-2 pagination -> scaffold -> lint --strict -> --self-test -> check.

Step A: probe <url> --save-cache .cache/probe [--mine-js] [--sitemap] [--from-file <snapshot>] [--headless]
  1. Reads robots.txt (crawl_delay, Sitemap:, Disallow match)
  2. Auto-decompresses gzip/deflate & decodes Content-Type / meta charset (UTF-8, Big5, GBK, GB18030)
  3. Checks in priority order:
       a. Direct JSON / GraphQL payload (infers items_path & >=98%-unique dedup_key)
       b. RSS / Atom XML feed
       c. Embedded hydration JSON (__NEXT_DATA__, __INITIAL_STATE__, __NUXT__, application/ld+json)
       d. Server-rendered HTML (runs prune_html boilerplate stripping)
       e. Optional --mine-js: fetches up to 5 same-origin <script src> chunks (512 KB cap) + inline scripts
          and regex-extracts hidden /api/, /v[1-4]/, and /graphql endpoints (mined_js_endpoints)
       f. Optional --sitemap: parses robots.txt Sitemap URLs / sitemap.xml (including 1-level sitemapindex)
  4. Emits suggested_scaffold_cmd when an endpoint is inferred.

Step B: Tier 2 Zero-Pip Stdlib CDP Headless Render/Capture, HAR Redaction & Replay Downgrade
  1. Render JS/SPA DOM + optional XHR HAR & cookies using system Chrome/Edge/Chromium (no Playwright/Selenium):
       `render <url> --out .cache/rendered.html --har-out .cache/capture.har --cookies-out .cache/cookies.json --wait-selector ".item" --click-selector ".load-more" --scroll-rounds 2`
     OR probe directly through the headless controller:
       `probe <url> --headless --wait-selector ".item" --scroll-rounds 2`
     (Auto-discovers SCRAPER_CHROME_BIN, PATH, macOS .app, Windows Chrome/Edge; supports --cdp-ws-url; fails fast with EXIT 4 if no browser binary is installed.)
     OR capture HAR only (`capture <url>`) / accept a user-exported Chrome DevTools `.har` file.
  2. Reduce & scrub secrets BEFORE LLM inspection:
       `ingest-har <file.har> --allowed-origins <origins>`
  3. Verify live Tier 1 replayability & minimize headers:
       `replay <endpoint> --method POST --seed-url <landing> [--cookies-file .cache/cookies.json] --body '<json>' --header '...' --minimize-headers`
  -> If `replayable_tier1 == true`, compile a standalone declarative Tier 1 `extract.py` (with `${ENV_VAR}` headers & CookieJar).

Step C: Tier 3 Fail-Fast Ceiling (`EXIT 2` `BLOCKED`)
  Stop immediately and report `blocked_by` (`waf_challenge`, `login_wall`, `rate_limited`, `forbidden`).
```
