# VirusTotal CLI: Phase-Wise Implementation Plan

This roadmap defines the implementation phases for the VirusTotal CLI utility.

## Phase 1: Environment Setup & API Client Core
**Goal:** Setup CLI arguments and HTTP session infrastructure.
- **Tasks:**
  - Setup CLI interface (`argparse`) with subcommands or flags: `file`, `url`, `domain`, `ip`, `--api-key`, `--upload`, `--mock`, `-o`.
  - Implement API key resolution (from CLI arg, `VT_API_KEY` env var, or fallback mock).
  - Implement HTTP request wrapper with headers and error handling (401, 403, 404, 429, 500).

## Phase 2: File Hashing & Upload Engine
**Goal:** Implement file hash lookup and upload workflows.
- **Tasks:**
  - Implement chunked local hashing (SHA-256, MD5, SHA-1).
  - Implement `GET /api/v3/files/{hash}` lookup.
  - Implement `POST /api/v3/files` and large-file `GET /api/v3/files/upload_url` upload dispatcher.
  - Implement analysis polling loop for uploaded files.

## Phase 3: URL, Domain & IP Intelligence Modules
**Goal:** Query network artifacts and submit URLs.
- **Tasks:**
  - Implement base64 URL identifier calculation and `GET /api/v3/urls/{id}`.
  - Implement `POST /api/v3/urls` submission and analysis polling.
  - Implement `GET /api/v3/domains/{domain}` and `GET /api/v3/ip_addresses/{ip}` queries.

## Phase 4: Telemetry & Rich Output Formatting
**Goal:** Build visual CLI dashboards and report exporter.
- **Tasks:**
  - Design `rich` tables displaying threat scores (e.g. `12 / 72 Malicious`), community scores, and top AV vendor detections (Kaspersky, CrowdStrike, Sophos, Microsoft Defender).
  - Implement structured JSON report exporter (`-o output.json`).

## Phase 5: Verification, Mock Mode & Documentation
**Goal:** Validate all query types and prepare project documentation.
- **Tasks:**
  - Build mock response simulator for offline testing.
  - Test file scan, URL scan, domain scan, and IP scan workflows.
  - Create `requirements.txt` (`requests`, `rich`).
  - Create comprehensive `README.md`.
