import json

import pytest

from mfa_audit.cli import main


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    out = tmp_path_factory.mktemp("demo")
    assert main(["demo", str(out)]) == 0
    return out


def test_demo_outputs(demo):
    for name in ("report.html", "report.md", "findings.json", "tenant/users.csv", "tenant/policies.json"):
        assert (demo / name).is_file()


@pytest.mark.parametrize("fmt", ["text", "json", "csv", "md", "html"])
def test_audit_formats(demo, capsys, fmt):
    assert main(["audit", str(demo / "tenant"), "-f", fmt]) == 0
    assert capsys.readouterr().out


def test_audit_output_file(demo, tmp_path):
    out = tmp_path / "r.json"
    assert main(["audit", str(demo / "tenant"), "-f", "json", "-o", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["findings"]


def test_audit_fail_on(demo):
    assert main(["audit", str(demo / "tenant"), "--fail-on", "critical", "-f", "json", "-o",
                 str(demo / "y.json")]) == 0
    assert main(["audit", str(demo / "tenant"), "--fail-on", "low", "-f", "json", "-o",
                 str(demo / "x.json")]) == 2


def test_audit_only_unknown_id(demo):
    with pytest.raises(SystemExit):
        main(["audit", str(demo / "tenant"), "--only", "NOPE1"])


def test_audit_only(demo, capsys):
    main(["audit", str(demo / "tenant"), "--only", "MFA001", "-f", "json"])
    data = json.loads(capsys.readouterr().out)
    assert {f["check"] for f in data["findings"]} == {"MFA001"}


@pytest.mark.parametrize("fmt", ["text", "json", "csv"])
def test_coverage_cmd(demo, capsys, fmt):
    assert main(["coverage", str(demo / "tenant"), "-f", fmt]) == 0
    assert capsys.readouterr().out


def test_checks_cmd(capsys):
    for fmt in ("text", "md", "json"):
        assert main(["checks", "-f", fmt]) == 0
    assert "CA005" in capsys.readouterr().out


def test_eval_cmd(capsys):
    assert main(["eval", "--tenants", "3", "--strict", "--no-roundtrip"]) == 0
    assert "known limits" in capsys.readouterr().out


def test_missing_folder_is_error(tmp_path, capsys):
    assert main(["audit", str(tmp_path / "nope")]) == 1
    assert "error" in capsys.readouterr().err


def test_bad_profile_is_error(demo, capsys):
    assert main(["audit", str(demo / "tenant"), "--profile", "zzz"]) == 1


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert "mfa-audit" in capsys.readouterr().out
