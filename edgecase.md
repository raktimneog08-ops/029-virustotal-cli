# VirusTotal CLI: Edge Cases & Resilience

This document outlines API rate limits, file size limits, networking anomalies, and resilience mechanisms implemented in the VirusTotal CLI tool.

## 1. API & Network Edge Cases

### A. Free Tier Rate Limiting (HTTP 429 Too Many Requests)
- **Scenario**: Public free API keys are restricted to 4 requests per minute and 500 requests per day. Exceeding this triggers `HTTP 429`.
- **Impact**: Script crashes or aborts analysis loops.
- **Mitigation**: Detect `HTTP 429`, extract `Retry-After` header if present, alert the user with remaining quota context, and implement configurable delay between queries in batch operations.

### B. Unseen Artifacts (HTTP 404 Not Found)
- **Scenario**: Querying a file hash or URL that has never been observed or submitted to VirusTotal previously.
- **Impact**: API returns `404 Not Found`.
- **Mitigation**: Catch `404` specifically. For file hash lookups, prompt or automatically offer the `--upload` flag to submit the file for first-time analysis. For URLs, submit the URL via `POST /api/v3/urls`.

### C. File Size Boundaries (>32 MB up to 650 MB)
- **Scenario**: Uploading a large installer or executable exceeding standard 32MB payload limit.
- **Impact**: `POST /api/v3/files` rejects payload with payload too large error.
- **Mitigation**: Inspect local file size before upload. If $> 32\text{MB}$, first request a designated large-file upload URL via `GET /api/v3/files/upload_url`, then stream upload to the dynamic endpoint.

### D. Asynchronous Polling Delays & Timeouts
- **Scenario**: Newly submitted files/URLs enter a busy backend queue, remaining in `queued` or `in-progress` status for minutes.
- **Impact**: CLI process hangs indefinitely.
- **Mitigation**: Implement polling limits with max attempts (e.g. 30 attempts at 3-second intervals) and timeout notifications with the analysis ID so the analyst can re-check later.

## 2. Environment & Operational Edge Cases

### A. Missing API Key / Offline Lab Testing
- **Scenario**: Running in an offline virtual machine or educational workshop without a valid API key.
- **Impact**: Authorization failure (`HTTP 401 Unauthorized`).
- **Mitigation**: Support a `--mock` mode and automated fallback that simulates realistic detection engine responses for testing CLI parsing, table rendering, and JSON formatting.

### B. Large File Memory Overflows
- **Scenario**: Hashing multi-gigabyte files locally.
- **Impact**: `MemoryError` if loaded entirely via `f.read()`.
- **Mitigation**: Compute SHA-256 and MD5 hashes using chunked streaming (64KB buffers).
