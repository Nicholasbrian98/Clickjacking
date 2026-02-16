"""Tests for clickjacking scanner against httpbin URLs."""

import pytest

from scan_clickjacking import scan_url

# Test matrix from docs/PLAN.md
TEST_CASES = [
    # (url, expected_vulnerable, description)
    (
        "https://httpbin.org/get",
        True,
        "Baseline vulnerable: no frame-restriction headers",
    ),
    (
        "https://httpbin.org/response-headers?X-Frame-Options=DENY",
        False,
        "Protected via X-Frame-Options",
    ),
    (
        "https://httpbin.org/response-headers?X-Frame-Options=SAMEORIGIN",
        False,
        "Protected (blocks cross-origin framing)",
    ),
    (
        "https://httpbin.org/response-headers?Content-Security-Policy=frame-ancestors%20%27none%27",
        False,
        "Protected via CSP frame-ancestors",
    ),
    (
        "https://httpbin.org/response-headers?Content-Security-Policy=frame-ancestors%20%27self%27",
        False,
        "Protected via CSP (same-origin only)",
    ),
    (
        "https://httpbin.org/response-headers?Content-Security-Policy=default-src%20%27self%27",
        True,
        "CSP present but no frame-ancestors → still vulnerable",
    ),
]


@pytest.mark.parametrize("url,expected_vulnerable,description", TEST_CASES)
def test_httpbin_vulnerability(url, expected_vulnerable, description):
    """Assert vulnerability assessment matches expected for httpbin test URLs."""
    report = scan_url(url)
    assert report["finding"]["vulnerable"] == expected_vulnerable, (
        f"Failed for {description}: got vulnerable={report['finding']['vulnerable']}"
    )


def test_invalid_url_returns_error_report():
    """Invalid URL should produce report with error, not vulnerable."""
    report = scan_url("not-a-url")
    assert report["finding"]["vulnerable"] is None
    assert report["finding"]["severity"] == "error"
    assert "error" in report["scan"]


def test_report_has_required_sections():
    """Report should contain all required sections."""
    report = scan_url("https://httpbin.org/get")
    assert "scan" in report
    assert "finding" in report
    assert "headers_analyzed" in report
    assert "recommendations" in report
    assert report["finding"]["owasp_category"] == "A06:2025"
    assert report["finding"]["cwe_id"] == "CWE-1021"
