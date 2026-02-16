# Clickjacking Vulnerability Scanner - Methodology and Report Plan

## OWASP & CWE Mapping

This scanner targets **clickjacking** (UI redress attacks), which maps to the following in OWASP Top 10:2025 and CWE:

| Framework             | Category / ID | Name                                                 |
| --------------------- | ------------- | ---------------------------------------------------- |
| **OWASP Top 10:2025** | A06:2025      | Insecure Design                                      |
| **CWE**               | CWE-1021      | Improper Restriction of Rendered UI Layers or Frames |

Clickjacking is a design and implementation weakness where applications fail to restrict whether they can be rendered in frames, iframes, or other embedding contexts. The absence of proper frame-restriction controls allows attackers to overlay invisible frames on top of decoy content, tricking users into performing unintended actions on the target application.

**Related context:** A02:2025 Security Misconfiguration is often cited in remediation, since fixing clickjacking typically involves adding or correcting security headers (X-Frame-Options, CSP frame-ancestors).

---

## Detection Methodology

Clickjacking is mitigated by headers that restrict whether a page can be loaded in frames/iframes. The scanner will check for the following:

### Headers to Analyze

| Header                    | Protective value                                              | Vulnerable / Weak                                   |
| ------------------------- | ------------------------------------------------------------- | --------------------------------------------------- |
| `X-Frame-Options`         | `DENY` or `SAMEORIGIN`                                        | Missing, or `ALLOW-FROM` (deprecated, poor support) |
| `Content-Security-Policy` | Contains `frame-ancestors 'none'` or `frame-ancestors 'self'` | Missing `frame-ancestors`, or `frame-ancestors *`   |

**Logic:**

- **Vulnerable**: Neither `X-Frame-Options` nor CSP `frame-ancestors` present, or both are permissive
- **Partial**: One protection present but weak (e.g. `SAMEORIGIN` alone; some framing still possible from same origin)
- **Not vulnerable**: `X-Frame-Options: DENY` or `frame-ancestors 'none'` (strong restrictions)

### Parsing Notes

- `Content-Security-Policy` may have multiple directives; extract only `frame-ancestors`
- Values like `frame-ancestors 'self'` restrict to same origin; `frame-ancestors 'none'` blocks all framing
- `X-Frame-Options: SAMEORIGIN` allows same-origin framing (e.g. internal iframes); still blocks cross-origin clickjacking

---

## Script Flow

```mermaid
flowchart TD
    A[Start: Receive URL] --> B[Validate URL]
    B -->|Invalid| C[Return error in report]
    B -->|Valid| D[HTTP GET request with follow redirects]
    D --> E[Extract response headers]
    E --> F[Parse X-Frame-Options]
    E --> G[Parse CSP frame-ancestors]
    F --> H[Assess vulnerability]
    G --> H
    H --> I[Build JSON report]
    I --> J[Output report to stdout/file]
```

### Steps

1. **Input**: Single URL by default; multi-URL via `--file urls.txt` flag (see [Batch Mode](#batch-mode))
2. **Validation**: Reject invalid URLs; optionally support `http` and `https`
3. **Request**: `GET` with redirect following (301/302), optional User-Agent
4. **Header extraction**: Read `X-Frame-Options`, `Content-Security-Policy` (and `Content-Security-Policy-Report-Only` if desired)
5. **Assessment**: Apply detection rules above
6. **Report generation**: Create JSON structure (see below)

---

## JSON Report Structure

```json
{
  "scan": {
    "target_url": "https://example.com",
    "final_url": "https://example.com/",
    "timestamp": "2025-02-16T12:00:00Z",
    "scan_type": "clickjacking"
  },
  "finding": {
    "vulnerable": true,
    "severity": "medium",
    "owasp_category": "A06:2025",
    "owasp_name": "Insecure Design",
    "cwe_id": "CWE-1021",
    "cwe_name": "Improper Restriction of Rendered UI Layers or Frames",
    "summary": "Target allows framing from any origin; susceptible to clickjacking"
  },
  "headers_analyzed": {
    "x_frame_options": {
      "present": false,
      "value": null
    },
    "content_security_policy": {
      "present": true,
      "raw": "default-src 'self'",
      "frame_ancestors": {
        "present": false,
        "value": null
      }
    }
  },
  "recommendations": [
    "Add X-Frame-Options: DENY header",
    "Add Content-Security-Policy: frame-ancestors 'none'"
  ]
}
```

### Report Fields

| Section              | Fields                                                  | Purpose                 |
| -------------------- | ------------------------------------------------------- | ----------------------- |
| **scan**             | `target_url`, `final_url`, `timestamp`, `scan_type`     | Traceability, redirects |
| **finding**          | `vulnerable`, `severity`, `owasp_*`, `cwe_*`, `summary` | OWASP mapping, severity |
| **headers_analyzed** | Raw and parsed header values                            | Evidence and auditing   |
| **recommendations**  | List of remediation steps                               | Actionable guidance     |

### Severity (suggested)

- **High**: No protection; clearly clickjackable
- **Medium**: Weak or partial protection; still exploitable in many cases
- **Low**: Protection present but could be hardened
- **Info**: Adequate protection in place

---

## CLI Interface

| Mode                     | Usage                                         | Description                                                |
| ------------------------ | --------------------------------------------- | ---------------------------------------------------------- |
| **Single URL** (default) | `python scan_clickjacking.py <url>`           | Stdout + append to `reports.json`                          |
| **Single, custom file**   | `python scan_clickjacking.py <url> -o path`  | Stdout + append to specified file                          |
| **Single, stdout only**  | `python scan_clickjacking.py <url> --no-append` | Stdout only                                                |
| **Batch**                | `python scan_clickjacking.py --file urls.txt` | Stdout; use `-o path` to append each report to file        |

Txt file format: one URL per line; blank lines and `#` comments ignored.

---

## Technology Choice

- **Python** (recommended): `requests` or `httpx` for HTTP, `json` for report, `argparse` for CLI
- **Node.js**: `fetch` or `axios`, `process.argv`
- **Shell**: `curl` + `jq` for quick scripts

---

## Edge Cases

- **Redirects**: Analyze headers of the final response after redirects
- **No response**: Report as scan error, not as vulnerable
- **Multiple CSP headers**: Use first or combine; CSP allows multiple headers to be merged
- **Case**: HTTP headers are case-insensitive; normalize when parsing

---

## Testing Strategy (httpbin)

Use httpbin's `/response-headers` endpoint to control headers and create both vulnerable and protected test cases. All URLs are publicly reachable and deterministic.

### Test Matrix

| ID  | URL                                                                                         | Expected `vulnerable` | Purpose                                               |
| --- | ------------------------------------------------------------------------------------------- | --------------------- | ----------------------------------------------------- |
| 1   | `https://httpbin.org/get`                                                                   | `true`                | Baseline vulnerable: no frame-restriction headers     |
| 2   | `https://httpbin.org/response-headers?X-Frame-Options=DENY`                                 | `false`               | Protected via X-Frame-Options                         |
| 3   | `https://httpbin.org/response-headers?X-Frame-Options=SAMEORIGIN`                           | `false`               | Protected (blocks cross-origin framing)               |
| 4   | `https://httpbin.org/response-headers?Content-Security-Policy=frame-ancestors%20%27none%27` | `false`               | Protected via CSP frame-ancestors                     |
| 5   | `https://httpbin.org/response-headers?Content-Security-Policy=frame-ancestors%20%27self%27` | `false`               | Protected via CSP (same-origin only)                  |
| 6   | `https://httpbin.org/response-headers?Content-Security-Policy=default-src%20%27self%27`     | `true`                | CSP present but no frame-ancestors → still vulnerable |

### Test URLs (copy-paste)

```
https://httpbin.org/get
https://httpbin.org/response-headers?X-Frame-Options=DENY
https://httpbin.org/response-headers?X-Frame-Options=SAMEORIGIN
https://httpbin.org/response-headers?Content-Security-Policy=frame-ancestors%20%27none%27
https://httpbin.org/response-headers?Content-Security-Policy=frame-ancestors%20%27self%27
https://httpbin.org/response-headers?Content-Security-Policy=default-src%20%27self%27
```

### Implementation

- **Unit tests**: pytest fixtures with the six URLs above; assert `finding.vulnerable` matches the expected column
- **Manual smoke test**: `python scan_clickjacking.py <url>` and inspect JSON output
- **Optional**: Add `example.com` as a real-world vulnerable baseline (no security headers)

---

## Batch Mode

When `--file urls.txt` is passed:

- Read URLs from file (one per line)
- Skip blank lines and lines starting with `#`
- Run scans **sequentially**
- Output a **combined report** with batch summary + array of per-URL reports
- On error for a single URL: include error in that report entry, continue with others

### Batch Report Structure

```json
{
  "batch": {
    "total_urls": 150,
    "scanned": 148,
    "errors": 2,
    "vulnerable_count": 42,
    "timestamp": "2025-02-16T14:00:00Z"
  },
  "reports": [
    { "scan": {...}, "finding": {...}, "headers_analyzed": {...}, "recommendations": [...] },
    ...
  ]
}
```

### Example Usage

```bash
python scan_clickjacking.py https://example.com
python scan_clickjacking.py --file targets.txt -o batch_report.json
```

---

## Optional Enhancements (Future)

1. **Proof-of-concept**: Output an HTML file that attempts to frame the target
2. **Parallel batch**: `--workers N` for concurrent scans
3. **Verification**: Attempt to load URL in an iframe and report success/failure (requires browser/headless)
