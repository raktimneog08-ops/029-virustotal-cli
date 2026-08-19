#!/usr/bin/env python3
"""
029 - VirusTotal CLI
A comprehensive command-line client for the VirusTotal v3 REST API.
"""

import os
import sys
import time
import json
import base64
import hashlib
import argparse
from datetime import datetime

# Try importing dependencies
try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False
    print("[!] 'requests' library not found. Install via: pip install requests")

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn
    RICH_AVAILABLE = True
    console = Console()
except ImportError:
    RICH_AVAILABLE = False
    console = None

VT_API_BASE = "https://www.virustotal.com/api/v3"
CHUNK_SIZE = 64 * 1024  # 64 KB for memory-efficient hashing


def compute_file_hashes(file_path: str) -> dict:
    """Calculates SHA-256, SHA-1, MD5, and size for a local file in chunks."""
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    size = 0

    with open(file_path, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            sha256.update(chunk)
            sha1.update(chunk)
            md5.update(chunk)
            size += len(chunk)

    return {
        "sha256": sha256.hexdigest(),
        "sha1": sha1.hexdigest(),
        "md5": md5.hexdigest(),
        "size_bytes": size,
        "size_mb": round(size / (1024 * 1024), 2)
    }


def encode_url_id(url: str) -> str:
    """Encodes a URL into the URL-safe base64 format required by VirusTotal v3."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("utf-8").strip("=")


class VirusTotalClient:
    """Live client interacting with the VirusTotal v3 REST API."""

    def __init__(self, api_key: str):
        self.api_key = api_key
        self.session = requests.Session()
        self.session.headers.update({
            "x-apikey": self.api_key,
            "Accept": "application/json"
        })

    def _handle_response(self, response: requests.Response) -> dict:
        """Parses API responses and provides clear error diagnostics."""
        if response.status_code == 200:
            return response.json()
        elif response.status_code == 404:
            return {"error": "Not Found (404)", "status_code": 404}
        elif response.status_code == 401:
            return {"error": "Unauthorized (401) - Invalid or missing API key.", "status_code": 401}
        elif response.status_code == 429:
            return {"error": "Quota Exceeded (429) - VirusTotal rate limit reached. Please wait or upgrade key.", "status_code": 429}
        elif response.status_code == 400:
            return {"error": f"Bad Request (400) - {response.text}", "status_code": 400}
        else:
            return {"error": f"HTTP {response.status_code} - {response.text}", "status_code": response.status_code}

    def get_file_report(self, file_hash: str) -> dict:
        url = f"{VT_API_BASE}/files/{file_hash}"
        try:
            resp = self.session.get(url, timeout=15)
            return self._handle_response(resp)
        except Exception as e:
            return {"error": f"Connection error: {str(e)}"}

    def upload_file(self, file_path: str) -> dict:
        file_size = os.path.getsize(file_path)
        upload_url = f"{VT_API_BASE}/files"

        # If file > 32 MB, obtain a dynamic large file upload endpoint
        if file_size > 32 * 1024 * 1024:
            try:
                resp = self.session.get(f"{VT_API_BASE}/files/upload_url", timeout=10)
                data = self._handle_response(resp)
                if "data" in data:
                    upload_url = data["data"]
            except Exception as e:
                return {"error": f"Failed to get large file upload URL: {str(e)}"}

        try:
            with open(file_path, "rb") as f:
                files = {"file": (os.path.basename(file_path), f)}
                resp = self.session.post(upload_url, files=files, timeout=60)
                return self._handle_response(resp)
        except Exception as e:
            return {"error": f"Upload failed: {str(e)}"}

    def get_url_report(self, target_url: str) -> dict:
        url_id = encode_url_id(target_url)
        endpoint = f"{VT_API_BASE}/urls/{url_id}"
        try:
            resp = self.session.get(endpoint, timeout=15)
            return self._handle_response(resp)
        except Exception as e:
            return {"error": f"Connection error: {str(e)}"}

    def submit_url(self, target_url: str) -> dict:
        endpoint = f"{VT_API_BASE}/urls"
        try:
            resp = self.session.post(endpoint, data={"url": target_url}, timeout=15)
            return self._handle_response(resp)
        except Exception as e:
            return {"error": f"URL submission failed: {str(e)}"}

    def get_domain_report(self, domain: str) -> dict:
        endpoint = f"{VT_API_BASE}/domains/{domain}"
        try:
            resp = self.session.get(endpoint, timeout=15)
            return self._handle_response(resp)
        except Exception as e:
            return {"error": f"Connection error: {str(e)}"}

    def get_ip_report(self, ip_address: str) -> dict:
        endpoint = f"{VT_API_BASE}/ip_addresses/{ip_address}"
        try:
            resp = self.session.get(endpoint, timeout=15)
            return self._handle_response(resp)
        except Exception as e:
            return {"error": f"Connection error: {str(e)}"}

    def poll_analysis(self, analysis_id: str, max_attempts: int = 15, delay: int = 3) -> dict:
        endpoint = f"{VT_API_BASE}/analyses/{analysis_id}"
        for attempt in range(1, max_attempts + 1):
            try:
                resp = self.session.get(endpoint, timeout=10)
                res = self._handle_response(resp)
                if "data" in res:
                    status = res["data"].get("attributes", {}).get("status")
                    if status == "completed":
                        return res
                time.sleep(delay)
            except Exception:
                time.sleep(delay)
        return {"error": "Analysis polling timed out."}


class MockVirusTotalClient:
    """Mock client simulating VirusTotal responses for testing and offline labs."""

    def __init__(self):
        pass

    def get_file_report(self, file_hash: str) -> dict:
        is_mal = "evil" in file_hash.lower() or file_hash.startswith("f4655") or file_hash.startswith("e9b")
        mal_count = 48 if is_mal else 0
        return {
            "data": {
                "id": file_hash,
                "type": "file",
                "attributes": {
                    "names": ["sample_payload.exe", "invoice_updater.bin"] if is_mal else ["clean_util.dll"],
                    "size": 1048576,
                    "type_description": "Win32 EXE" if is_mal else "Dynamic Link Library",
                    "last_analysis_date": int(time.time()),
                    "reputation": -75 if is_mal else 10,
                    "last_analysis_stats": {
                        "malicious": mal_count,
                        "suspicious": 2 if is_mal else 0,
                        "undetected": 72 - mal_count,
                        "harmless": 0
                    },
                    "last_analysis_results": {
                        "Kaspersky": {"category": "malicious" if is_mal else "undetected", "result": "HEUR:Trojan.Win32.Generic" if is_mal else None},
                        "CrowdStrike": {"category": "malicious" if is_mal else "undetected", "result": "win/malicious_confidence_90%" if is_mal else None},
                        "Microsoft": {"category": "malicious" if is_mal else "undetected", "result": "Trojan:Win32/Wacatac.B!ml" if is_mal else None},
                        "Sophos": {"category": "malicious" if is_mal else "undetected", "result": "Mal/Generic-S" if is_mal else None},
                        "Google": {"category": "undetected", "result": None}
                    }
                }
            }
        }

    def upload_file(self, file_path: str) -> dict:
        return {"data": {"id": "mock_analysis_file_12345", "type": "analysis"}}

    def get_url_report(self, target_url: str) -> dict:
        is_phish = "login" in target_url.lower() or "verify" in target_url.lower() or "192.168" in target_url
        mal_count = 18 if is_phish else 0
        return {
            "data": {
                "id": encode_url_id(target_url),
                "type": "url",
                "attributes": {
                    "url": target_url,
                    "last_analysis_date": int(time.time()),
                    "last_analysis_stats": {
                        "malicious": mal_count,
                        "suspicious": 3 if is_phish else 0,
                        "undetected": 75 - mal_count,
                        "harmless": 2
                    },
                    "last_analysis_results": {
                        "Google Safebrowsing": {"category": "malicious" if is_phish else "undetected", "result": "phishing" if is_phish else None},
                        "CRDF": {"category": "malicious" if is_phish else "undetected", "result": "Malicious site" if is_phish else None},
                        "Fortinet": {"category": "malicious" if is_phish else "undetected", "result": "Phishing" if is_phish else None},
                        "Clean Browsing": {"category": "undetected", "result": None}
                    }
                }
            }
        }

    def submit_url(self, target_url: str) -> dict:
        return {"data": {"id": "mock_analysis_url_67890", "type": "analysis"}}

    def get_domain_report(self, domain: str) -> dict:
        is_bad = "evil" in domain.lower() or domain.endswith(".xyz") or domain.endswith(".tk")
        mal_count = 24 if is_bad else 0
        return {
            "data": {
                "id": domain,
                "type": "domain",
                "attributes": {
                    "reputation": -50 if is_bad else 15,
                    "last_analysis_stats": {
                        "malicious": mal_count,
                        "suspicious": 1 if is_bad else 0,
                        "undetected": 70 - mal_count,
                        "harmless": 5
                    },
                    "last_analysis_results": {
                        "Kaspersky": {"category": "malicious" if is_bad else "undetected", "result": "Malicious" if is_bad else None},
                        "Sophos": {"category": "malicious" if is_bad else "undetected", "result": "Phishing" if is_bad else None}
                    }
                }
            }
        }

    def get_ip_report(self, ip_address: str) -> dict:
        is_bad = ip_address.startswith("198.51") or ip_address.startswith("192.168")
        mal_count = 12 if is_bad else 0
        return {
            "data": {
                "id": ip_address,
                "type": "ip_address",
                "attributes": {
                    "country": "US",
                    "as_owner": "Simulated Threat Hosting Provider LLC",
                    "reputation": -30 if is_bad else 5,
                    "last_analysis_stats": {
                        "malicious": mal_count,
                        "suspicious": 2 if is_bad else 0,
                        "undetected": 68 - mal_count,
                        "harmless": 2
                    },
                    "last_analysis_results": {
                        "AlienVault": {"category": "malicious" if is_bad else "undetected", "result": "Scanning Host" if is_bad else None},
                        "AbuseIPDB": {"category": "malicious" if is_bad else "undetected", "result": "Malicious Host" if is_bad else None}
                    }
                }
            }
        }

    def poll_analysis(self, analysis_id: str, max_attempts: int = 5, delay: int = 1) -> dict:
        return self.get_file_report("mock_sample_hash_completed")


def render_report(report_type: str, item_identifier: str, data: dict):
    """Renders formatted rich tables and summary panels."""
    if "error" in data:
        err_msg = f"[bold red][!] Error: {data['error']}[/bold red]"
        if RICH_AVAILABLE:
            console.print(Panel(err_msg, title="[bold red]VirusTotal API Error[/bold red]", border_style="red"))
        else:
            print(f"[!] Error: {data['error']}")
        return

    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    results = attrs.get("last_analysis_results", {})
    
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    undetected = stats.get("undetected", 0)
    harmless = stats.get("harmless", 0)
    total_engines = malicious + suspicious + undetected + harmless

    # Determine risk badge
    if malicious >= 5:
        score_color = "red"
        verdict = "MALICIOUS"
    elif malicious > 0 or suspicious > 0:
        score_color = "yellow"
        verdict = "SUSPICIOUS"
    else:
        score_color = "green"
        verdict = "CLEAN / BENIGN"

    last_date_epoch = attrs.get("last_analysis_date")
    date_str = datetime.fromtimestamp(last_date_epoch).strftime("%Y-%m-%d %H:%M:%S UTC") if last_date_epoch else "N/A"

    if not RICH_AVAILABLE:
        print("\n" + "=" * 60)
        print(f"VirusTotal Report: {report_type.upper()} [{item_identifier}]")
        print(f"Verdict: {verdict} ({malicious}/{total_engines} Malicious)")
        print(f"Stats: Malicious: {malicious}, Suspicious: {suspicious}, Undetected: {undetected}, Harmless: {harmless}")
        print("Vendor Detections:")
        for vendor, res in results.items():
            if res.get("category") in ["malicious", "suspicious"]:
                print(f"  - {vendor}: {res.get('result', 'Flagged')}")
        print("=" * 60 + "\n")
        return

    # Header Panel
    panel_text = (
        f"[bold white]Target {report_type.capitalize()}:[/bold white] [cyan]{item_identifier}[/cyan]\n"
        f"[bold white]Security Verdict:[/bold white] [{score_color} bold]{verdict}[/{score_color} bold]\n"
        f"[bold white]Detection Score:[/bold white]  [{score_color} bold]{malicious} / {total_engines} Security Vendors Flagged This Target[/{score_color} bold]\n"
        f"[bold white]Last Analyzed:[/bold white]    {date_str}"
    )
    console.print(Panel(panel_text, title=f"[bold {score_color}]VirusTotal {report_type.capitalize()} Intelligence[/bold {score_color}]", border_style=score_color))

    # Engine Detection Breakdown Table
    flagged_vendors = [(v, r) for v, r in results.items() if r.get("category") in ["malicious", "suspicious"]]
    if flagged_vendors:
        table = Table(title="[bold red]Security Vendor Detections[/bold red]", show_header=True, header_style="bold red")
        table.add_column("Security Vendor", style="cyan")
        table.add_column("Category", justify="center")
        table.add_column("Threat Classification / Signature", style="bold white")

        for vendor, res in flagged_vendors:
            cat = res.get("category", "").upper()
            cat_color = "red" if cat == "MALICIOUS" else "yellow"
            table.add_row(vendor, f"[{cat_color}]{cat}[/{cat_color}]", res.get("result") or "Generic Threat")

        console.print(table)
    else:
        console.print("[green][+] 0 security vendors detected threats in this artifact.[/green]\n")


def main():
    # Common parent parser so flags work before or after subcommands
    common_parser = argparse.ArgumentParser(add_help=False)
    common_parser.add_argument("-k", "--api-key", default=os.getenv("VT_API_KEY"), help="VirusTotal API Key (or set VT_API_KEY env var)")
    common_parser.add_argument("--mock", action="store_true", help="Use offline mock simulation mode for testing")
    common_parser.add_argument("-o", "--output", help="Export diagnostic telemetry report to JSON")

    parser = argparse.ArgumentParser(
        description="029 - VirusTotal CLI: Threat Intelligence & Scanner",
        parents=[common_parser]
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Analysis mode")

    # Subcommand: file
    file_parser = subparsers.add_parser("file", parents=[common_parser], help="Scan a local file or query by hash")
    file_parser.add_argument("target", help="File path or SHA-256/SHA-1/MD5 hash")
    file_parser.add_argument("--upload", action="store_true", help="Upload file to VirusTotal if hash is not found or for re-analysis")

    # Subcommand: url
    url_parser = subparsers.add_parser("url", parents=[common_parser], help="Scan and analyze a URL")
    url_parser.add_argument("target", help="Target URL to query or submit")
    url_parser.add_argument("--rescan", action="store_true", help="Force re-submission of URL for fresh scan")

    # Subcommand: domain
    domain_parser = subparsers.add_parser("domain", parents=[common_parser], help="Query domain reputation")
    domain_parser.add_argument("target", help="Domain name (e.g. evil-domain.com)")

    # Subcommand: ip
    ip_parser = subparsers.add_parser("ip", parents=[common_parser], help="Query IP address reputation")
    ip_parser.add_argument("target", help="IP address (e.g. 198.51.100.45)")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    # Initialize client
    if args.mock or not args.api_key:
        if not args.mock and not args.api_key:
            if RICH_AVAILABLE:
                console.print("[bold yellow][*] Notice: No API key provided (set --api-key or VT_API_KEY). Running in offline MOCK mode.[/bold yellow]")
            else:
                print("[*] Notice: No API key provided. Running in offline MOCK mode.")
        client = MockVirusTotalClient()
    else:
        client = VirusTotalClient(api_key=args.api_key)

    report_data = {}
    report_type = args.command
    item_id = args.target

    # 1. FILE ANALYSIS
    if args.command == "file":
        target = args.target
        if os.path.exists(target) and os.path.isfile(target):
            hashes = compute_file_hashes(target)
            item_id = hashes["sha256"]
            if RICH_AVAILABLE:
                console.print(f"[*] Computed SHA-256: [cyan]{hashes['sha256']}[/cyan] ({hashes['size_mb']} MB)")
            else:
                print(f"[*] Computed SHA-256: {hashes['sha256']}")

            report_data = client.get_file_report(hashes["sha256"])

            # If 404 or forced upload, upload file
            if (report_data.get("status_code") == 404 or args.upload) and not isinstance(client, MockVirusTotalClient):
                if RICH_AVAILABLE:
                    console.print("[bold yellow][*] Submitting file to VirusTotal for analysis...[/bold yellow]")
                else:
                    print("[*] Submitting file to VirusTotal...")
                upload_res = client.upload_file(target)
                if "data" in upload_res:
                    analysis_id = upload_res["data"]["id"]
                    if RICH_AVAILABLE:
                        console.print(f"[*] Polling analysis ID: [cyan]{analysis_id}[/cyan]")
                    report_data = client.poll_analysis(analysis_id)
        else:
            # Query directly as hash string
            report_data = client.get_file_report(target)

    # 2. URL ANALYSIS
    elif args.command == "url":
        if args.rescan:
            submit_res = client.submit_url(args.target)
            if "data" in submit_res and not isinstance(client, MockVirusTotalClient):
                analysis_id = submit_res["data"]["id"]
                report_data = client.poll_analysis(analysis_id)
            else:
                report_data = client.get_url_report(args.target)
        else:
            report_data = client.get_url_report(args.target)
            if report_data.get("status_code") == 404 and not isinstance(client, MockVirusTotalClient):
                submit_res = client.submit_url(args.target)
                if "data" in submit_res:
                    report_data = client.poll_analysis(submit_res["data"]["id"])

    # 3. DOMAIN ANALYSIS
    elif args.command == "domain":
        report_data = client.get_domain_report(args.target)

    # 4. IP ANALYSIS
    elif args.command == "ip":
        report_data = client.get_ip_report(args.target)

    # Render Visual Dashboard
    render_report(report_type, item_id, report_data)

    # Export JSON
    if args.output and report_data:
        try:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(report_data, f, indent=2)
            export_msg = f"[+] Report exported to '{args.output}'"
            if RICH_AVAILABLE:
                console.print(f"[bold green]{export_msg}[/bold green]")
            else:
                print(export_msg)
        except Exception as e:
            print(f"[-] Failed to export JSON report: {e}")


if __name__ == "__main__":
    main()
