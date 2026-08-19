# VirusTotal CLI: System Architecture

## 1. High-Level Architecture Overview
The **VirusTotal CLI** is a modular security analysis and threat intelligence tool interfacing with the **VirusTotal v3 REST API**. It automates reputation assessment, file/URL submissions, and threat telemetry aggregation for SOC analysts, incident responders, and security engineers.

## 2. API Endpoints & REST Architecture

### A. Authentication & Session Management
- **Header**: `x-apikey: <VT_API_KEY>`
- **Session Pooling**: Standard HTTP `requests.Session` with retry adapters and backoff.

### B. Core Functional Endpoints
1. **File Hash Lookup**:
   - `GET /api/v3/files/{id}` (where `{id}` is SHA-256, SHA-1, or MD5).
2. **File Direct Upload & Large File URL**:
   - `POST /api/v3/files` (for files $\le 32\text{MB}$).
   - `GET /api/v3/files/upload_url` -> `POST {upload_url}` (for files $> 32\text{MB}$).
3. **URL Submission & Lookup**:
   - `POST /api/v3/urls` (data: `url=<target_url>`).
   - `GET /api/v3/urls/{id}` (where `{id}` is base64-encoded URL string without trailing `=`).
4. **Domain & IP Intelligence**:
   - `GET /api/v3/domains/{domain}`
   - `GET /api/v3/ip_addresses/{ip}`
5. **Asynchronous Analysis Polling**:
   - `GET /api/v3/analyses/{id}` (polling until status changes from `queued` / `in-progress` to `completed`).

## 3. Core System Components

```
                    +------------------------------------+
                    |        CLI Interface (argparse)    |
                    | (file | url | domain | ip | scan)  |
                    +-----------------+------------------+
                                      |
                    +-----------------v------------------+
                    |    Input Sanitizer & Hash Engine   |
                    | (SHA-256, MD5, base64 URL encoder) |
                    +-----------------+------------------+
                                      |
                    +-----------------v------------------+
                    |      VT v3 API Client Manager      |
                    | (Rate Limiter, Poller, Mock Mode)  |
                    +-----------------+------------------+
                                      |
            +-------------------------+-------------------------+
            |                                                   |
+-----------v-----------+                           +-----------v-----------+
| Rich Telemetry UI     |                           | Structured JSON Exporter|
| (Score, Engine Badges)|                           | (SIEM / Pipeline logs)|
+-----------------------+                           +-----------------------+
```

### A. Input Sanitizer & Hash Engine
- Calculates local SHA-256, SHA-1, and MD5 hashes chunk-by-chunk for local files to query existing VT reports before triggering uploads.
- Standardizes URLs and encodes them into URL-safe base64 strings required by VT API.

### B. Polling & Analysis Orchestrator
- For newly submitted files/URLs, captures the `analysis_id` returned by VirusTotal and polls `/api/v3/analyses/{id}` with exponential backoff until scan engines conclude analysis.

### C. Telemetry & Presentation Layer
- Formats detection engines (e.g. Kaspersky, CrowdStrike, Microsoft, Sophos) into structured categories (`Malicious`, `Suspicious`, `Undetected`, `Harmless`).
- Generates rich summary panels and exports machine-readable JSON reports.
