# Clickjacking Vulnerability Scanner

Scans URLs for clickjacking (UI redress) vulnerability. Maps to **OWASP Top 10:2025 A06** (Insecure Design) and **CWE-1021** (Improper Restriction of Rendered UI Layers or Frames).

## Setup

```bash
python3 -m venv venv
source venv/bin/activate   # On Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

**Single URL:**
```bash
python scan_clickjacking.py https://example.com
```

**Batch (from file):**
```bash
python scan_clickjacking.py --file urls.txt
```

**Single runs** append to `reports.json` by default (stdout + file). Use `-o path` to specify a different file, or `--no-append` for stdout only.

**Batch with -o** appends each report to the specified file.

## File format (batch)

One URL per line. Blank lines and lines starting with `#` are ignored.

## Testing

```bash
pytest tests/ -v
```

Uses httpbin.org URLs for deterministic vulnerability/protected test cases. See [docs/PLAN.md](docs/PLAN.md) for methodology.
