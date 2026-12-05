import csv
import io
import json
import re

from mfa_audit import report
from mfa_audit.synth import DEMO_PLANTS, generate


def rep():
    return report.build(generate(7, list(DEMO_PLANTS)).tenant)


def test_build_shape():
    r = rep()
    assert {"tenant", "coverage", "findings", "checks", "severity_counts"} <= set(r)
    assert sum(r["severity_counts"].values()) == len(r["findings"])


def test_json_roundtrip():
    r = rep()
    assert json.loads(report.to_json(r))["findings"] == r["findings"]


def test_csv_rows_match_findings():
    r = rep()
    rows = list(csv.DictReader(io.StringIO(report.to_csv(r))))
    assert len(rows) == len(r["findings"]) and rows[0]["check"]


def test_coverage_csv_and_text():
    r = rep()
    assert report.coverage_csv(r).startswith("user,status,admin")
    assert "MFA coverage" in report.coverage_text(r)


def test_markdown_escapes_pipes():
    r = rep()
    r["findings"][0]["message"] = "a|b"
    assert "a\\|b" in report.to_markdown(r)


def test_text_report():
    assert "MFA coverage:" in report.to_text(rep())


def test_html_self_contained():
    html = report.to_html(rep())
    assert "<title>MFA Audit Report</title>" in html
    assert not re.search(r"""(src|href)\s*=\s*["']?(https?:)?//""", html)
    assert "@import" not in html and "fonts.googleapis" not in html
    assert "prefers-reduced-motion" in html and 'data-theme="dark"' in html


def test_html_escapes_script_close():
    r = rep()
    r["findings"][0]["message"] = "</script><script>alert(1)</script>"
    html = report.to_html(r)
    assert html.count("</script>") == 2
