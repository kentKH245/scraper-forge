# Forged Bundle Layout & Registry Schema (v3.0)

Use `python3 scripts/scraper_engine.py forge <url> <site-slug>` (one-shot) or `scaffold <site-slug> ...` to generate all bundle files atomically and upsert `scrapers/registry.json`.

## Allowlisted Shareable Bundle Files (`scrapers/<site-slug>/`)

| File | Required | Purpose |
| :--- | :---: | :--- |
| `SKILL.md` | Yes | Standalone bundle guide, Handoff Prompt, Run Mode, Repair Mode |
| `manifest.json` | Yes | Metadata (`name`, `version`, `site`, `start_url`, `tier`, `dedup_key`, `required_fields`, `auth_env_vars`, `last_verified`) |
| `extract.py` | Yes | Standalone zero-dependency stdlib Python 3 CLI (`EXIT 0/1/2/3/4`) |
| `schema.json` | Optional | Declarative `source_type`, `items_path`, `fields`, `headers`, `transforms`, `detail`, `field_fallbacks`, `pagination`, `hydration_key`, `url_base` |
| `memory.md` | Yes | Public technical drift notes only (zero secrets or PII) |
| `config.example.json` | Yes | Non-secret defaults and optional env var names |
| `.gitignore` | Yes | Excludes `.env`, `.cache/`, `cookies.json`, `*.jsonl`, `*.csv`, `*.db`, `data.md`, `*.bak`, `*.har`, `.state.json`, `.etag.json`, `.baseline.json`, `*.lock` |

## `scrapers/registry.json` & `outputs/.runs.jsonl`

- `scrapers/registry.json` is updated atomically via `fcntl.flock` by `scaffold` / `forge` (`"version": "3.0.0"`).
- `outputs/.runs.jsonl` records every `run-all` execution for the `health` fleet dashboard.

## Pre-Share Lint & Packaging

```bash
python3 scripts/scraper_engine.py lint <site-slug> --strict
python3 scripts/scraper_engine.py package <site-slug>
python3 scripts/scraper_engine.py purge <site-slug>
```
