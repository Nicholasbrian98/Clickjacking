#!/usr/bin/env python3
"""
Clickjacking vulnerability scanner.

OWASP Top 10:2025 A06 - Insecure Design
CWE-1021: Improper Restriction of Rendered UI Layers or Frames

Usage:
  python scan_clickjacking.py <url>           # stdout + append to reports.json
  python scan_clickjacking.py <url> -o file  # stdout + append to file
  python scan_clickjacking.py <url> --no-append  # stdout only
  python scan_clickjacking.py --file urls.txt [-o report.json]
"""

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

OWASP_CATEGORY = "A06:2025"
OWASP_NAME = "Insecure Design"
CWE_ID = "CWE-1021"
CWE_NAME = "Improper Restriction of Rendered UI Layers or Frames"

USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)


def is_valid_url(url: str) -> bool:
    """Validate URL format (http or https)."""
    try:
        result = urlparse(url)
        return bool(result.scheme in ("http", "https") and result.netloc)
    except Exception:
        return False


def parse_frame_ancestors(csp_header: str) -> dict:
    """Extract frame-ancestors directive from CSP header."""
    if not csp_header or not isinstance(csp_header, str):
        return {"present": False, "value": None}

    # CSP can have multiple directives; find frame-ancestors
    match = re.search(
        r"frame-ancestors\s+([^;]+)",
        csp_header,
        re.IGNORECASE,
    )
    if not match:
        return {"present": False, "value": None}

    value = match.group(1).strip()
    return {"present": True, "value": value}


def is_protective_x_frame_options(value: str) -> bool:
    """X-Frame-Options DENY or SAMEORIGIN blocks cross-origin framing."""
    if not value:
        return False
    normalized = value.strip().upper()
    return normalized in ("DENY", "SAMEORIGIN")


def is_protective_frame_ancestors(value: str) -> bool:
    """CSP frame-ancestors 'none' or 'self' provides protection."""
    if not value:
        return False
    normalized = value.strip().lower()
    # 'none' blocks all; 'self' restricts to same origin
    if "'none'" in normalized or '"none"' in normalized:
        return True
    if "'self'" in normalized or '"self"' in normalized:
        return True
    # '*' allows all = not protective
    return False


def assess_vulnerability(
    x_frame_options: str | None,
    frame_ancestors: dict,
) -> tuple[bool, str, list[str]]:
    """
    Assess if target is vulnerable to clickjacking.
    Returns (vulnerable, severity, recommendations).
    """
    recommendations = []

    xfo_protective = is_protective_x_frame_options(x_frame_options or "")
    csp_protective = frame_ancestors.get("present") and is_protective_frame_ancestors(
        frame_ancestors.get("value") or ""
    )

    if xfo_protective or csp_protective:
        vulnerable = False
        severity = "info"
        return vulnerable, severity, recommendations

    # Vulnerable
    vulnerable = True
    severity = "high" if not x_frame_options and not frame_ancestors.get("present") else "medium"

    if not x_frame_options:
        recommendations.append("Add X-Frame-Options: DENY header")
    elif not is_protective_x_frame_options(x_frame_options):
        recommendations.append("Set X-Frame-Options to DENY or SAMEORIGIN")

    if not frame_ancestors.get("present"):
        recommendations.append(
            "Add Content-Security-Policy: frame-ancestors 'none'"
        )
    elif not csp_protective:
        recommendations.append(
            "Set Content-Security-Policy frame-ancestors to 'none' or 'self'"
        )

    return vulnerable, severity, recommendations


def build_summary(vulnerable: bool) -> str:
    """Build human-readable summary."""
    if vulnerable:
        return "Target allows framing from any origin; susceptible to clickjacking"
    return "Target has frame-restriction headers; protected against clickjacking"


def scan_url(url: str) -> dict:
    """Scan a single URL for clickjacking vulnerability."""
    target_url = url.strip()
    if not is_valid_url(target_url):
        return {
            "scan": {
                "target_url": target_url,
                "final_url": None,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "scan_type": "clickjacking",
                "error": "Invalid URL",
            },
            "finding": {
                "vulnerable": None,
                "severity": "error",
                "owasp_category": OWASP_CATEGORY,
                "owasp_name": OWASP_NAME,
                "cwe_id": CWE_ID,
                "cwe_name": CWE_NAME,
                "summary": "Scan failed: invalid URL",
            },
            "headers_analyzed": None,
            "recommendations": [],
        }

    try:
        resp = requests.get(
            target_url,
            allow_redirects=True,
            timeout=30,
            headers={"User-Agent": USER_AGENT},
        )
        resp.raise_for_status()
    except requests.RequestException as e:
        return {
            "scan": {
                "target_url": target_url,
                "final_url": None,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "scan_type": "clickjacking",
                "error": str(e),
            },
            "finding": {
                "vulnerable": None,
                "severity": "error",
                "owasp_category": OWASP_CATEGORY,
                "owasp_name": OWASP_NAME,
                "cwe_id": CWE_ID,
                "cwe_name": CWE_NAME,
                "summary": f"Scan failed: {e}",
            },
            "headers_analyzed": None,
            "recommendations": [],
        }

    headers = resp.headers
    x_frame_options = headers.get("X-Frame-Options")
    csp_raw = headers.get("Content-Security-Policy", "")
    frame_ancestors = parse_frame_ancestors(csp_raw)

    vulnerable, severity, recommendations = assess_vulnerability(
        x_frame_options, frame_ancestors
    )

    return {
        "scan": {
            "target_url": target_url,
            "final_url": resp.url,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "scan_type": "clickjacking",
        },
        "finding": {
            "vulnerable": vulnerable,
            "severity": severity,
            "owasp_category": OWASP_CATEGORY,
            "owasp_name": OWASP_NAME,
            "cwe_id": CWE_ID,
            "cwe_name": CWE_NAME,
            "summary": build_summary(vulnerable),
        },
        "headers_analyzed": {
            "x_frame_options": {
                "present": x_frame_options is not None,
                "value": x_frame_options,
            },
            "content_security_policy": {
                "present": bool(csp_raw),
                "raw": csp_raw or None,
                "frame_ancestors": frame_ancestors,
            },
        },
        "recommendations": recommendations,
    }


DEFAULT_REPORT_FILE = "reports.json"


def append_reports_to_file(new_reports: list[dict], path: str) -> None:
    """Append report(s) to a JSON file. File stores an array of reports."""
    reports = []
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, list):
                reports = data
            else:
                reports = [data]
    except FileNotFoundError:
        pass
    except json.JSONDecodeError:
        pass

    reports.extend(new_reports)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(reports, f, indent=2)


def load_urls_from_file(path: str) -> list[str]:
    """Load URLs from file, one per line. Skip blanks and # comments."""
    urls = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return urls


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scan URLs for clickjacking vulnerability (OWASP A06:2025, CWE-1021)"
    )
    parser.add_argument(
        "url",
        nargs="?",
        help="Single URL to scan",
    )
    parser.add_argument(
        "--file",
        "-f",
        metavar="PATH",
        help="File with URLs to scan (one per line)",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="Report file to append to (default: reports.json for single run)",
    )
    parser.add_argument(
        "--no-append",
        action="store_true",
        help="Do not append to report file; stdout only",
    )
    args = parser.parse_args()

    if args.file:
        try:
            urls = load_urls_from_file(args.file)
        except FileNotFoundError:
            print(f"Error: File not found: {args.file}", file=sys.stderr)
            return 1
        except OSError as e:
            print(f"Error reading file: {e}", file=sys.stderr)
            return 1

        if not urls:
            print("Error: No URLs found in file", file=sys.stderr)
            return 1

        reports = []
        vulnerable_count = 0
        errors = 0

        for url in urls:
            report = scan_url(url)
            reports.append(report)
            if report["finding"].get("vulnerable") is True:
                vulnerable_count += 1
            elif report["finding"].get("vulnerable") is None:
                errors += 1

        batch_report = {
            "batch": {
                "total_urls": len(urls),
                "scanned": len(urls),
                "errors": errors,
                "vulnerable_count": vulnerable_count,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
            "reports": reports,
        }

        output = json.dumps(batch_report, indent=2)
        print(output)

        if args.output and not args.no_append:
            append_reports_to_file(reports, args.output)
            print(f"Appended {len(reports)} report(s) to {args.output}", file=sys.stderr)

    else:
        if not args.url:
            parser.error("Either provide a URL or use --file")
            return 1

        report = scan_url(args.url)
        output = json.dumps(report, indent=2)

        print(output)

        if not args.no_append:
            report_path = args.output or DEFAULT_REPORT_FILE
            append_reports_to_file([report], report_path)
            print(f"Appended to {report_path}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
