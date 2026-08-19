# 029 - VirusTotal CLI

A command-line threat intelligence and security analysis tool interfacing directly with the **VirusTotal v3 REST API**. It allows security analysts, incident responders, and malware researchers to analyze **Files (by hash or direct upload)**, **URLs**, **Domains**, and **IP Addresses** with automated analysis polling, rate limit handling, and rich terminal telemetry.

## 🚀 Features
- **File Reputation & Upload Scanner**:
  - Computes SHA-256, SHA-1, and MD5 hashes chunk-by-chunk locally.
  - Queries existing intelligence without needing to upload files over the wire.
  - Direct file upload support with automatic dynamic URL acquisition for large binaries ($> 32\text{MB}$).
- **URL Scanner & Submission**:
  - Encodes target URLs to base64 identifiers for instant lookup.
  - Submits unobserved or stale URLs for fresh dynamic analysis.
- **Domain & IP Address Intelligence**:
  - Queries domain categories, reputation scores, and security vendor detections.
  - Pulls IP threat scores, ASN owners, and country classifications.
- **Asynchronous Analysis Polling**:
  - Tracks newly submitted artifacts via `/api/v3/analyses/{id}` until multi-engine scanning concludes.
- **Offline Mock / Demonstration Mode**:
  - Full simulation mode (`--mock`) enabling offline laboratory training, demonstrations, and CI/CD validation without requiring live API keys.
- **Rich Dashboard & JSON Export**:
  - Visual summary panels, risk meters, and detailed vendor detection tables.
  - Machine-readable JSON export (`-o`) for ingestion into SIEM/SOAR pipelines.

## ⚙️ Setup & Installation
1. Ensure Python 3.10+ is installed.
2. Install the required dependencies:
   ```bash
   pip install -r requirements.txt
   ```
   *(Dependencies: `requests`, `rich`)*

3. (Optional) Set your VirusTotal API key in your environment:
   ```bash
   export VT_API_KEY="your_api_key_here"  # Linux / macOS
   $env:VT_API_KEY="your_api_key_here"   # Windows PowerShell
   ```

## 🛠️ Usage Examples

### 1. File Hash / Local File Analysis
Analyze a local file (computes hash and queries VT):
```bash
python vt_cli.py file /path/to/suspicious_sample.exe
```

Query by raw SHA-256 hash:
```bash
python vt_cli.py file e9b0021b33230c18c21a46b0a68d06b6a09074092b3a1a457497d47ba8fe899a
```

Force file upload for scanning:
```bash
python vt_cli.py file sample.exe --upload
```

### 2. URL Analysis
Scan a suspicious URL:
```bash
python vt_cli.py url "http://login-verification-secure.com/auth"
```

Force re-scan:
```bash
python vt_cli.py url "http://phishing-site.xyz" --rescan
```

### 3. Domain & IP Intelligence
Query a domain:
```bash
python vt_cli.py domain evil-bank-update.xyz
```

Query an IP address:
```bash
python vt_cli.py ip 198.51.100.45
```

### 4. Export Telemetry to JSON
```bash
python vt_cli.py file sample.exe -o report.json
```

### 5. Offline Simulation / Mock Mode
```bash
python vt_cli.py file sample_malware.exe --mock
python vt_cli.py url "http://phish-bank.com/login" --mock
```

## 📄 Documentation
- [System Architecture](architecture.md)
- [Edge Cases & Resilience](edgecase.md)
- [Phase-Wise Implementation Plan](phase-wise-implementation.md)

## ⚠️ Disclaimer
**WARNING:** This tool was built exclusively for educational, defensive, and authorized security research purposes.
