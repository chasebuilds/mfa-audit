import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "mfa_audit"
BANNED = {"socket", "urllib", "http", "ssl", "requests", "subprocess", "httpx", "aiohttp", "ftplib", "smtplib"}
TEXT = {".py", ".md", ".toml", ".yml", ".yaml", ".json", ".csv", ".html", ".txt", ".cfg", ".gitattributes", ""}


def test_src_never_imports_network_modules():
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [node.module]
            for n in names:
                assert n.split(".")[0] not in BANNED, f"{path.name} imports {n}"


def _files():
    for p in ROOT.rglob("*"):
        rel = p.relative_to(ROOT).parts
        if any(part.startswith(".") and part != ".github" for part in rel[:-1]):
            continue
        if any(part in ("venv", ".venv", "__pycache__", "build", "dist") or part.endswith(".egg-info")
               for part in rel):
            continue
        if p.is_file() and (p.suffix in TEXT or p.name in (".gitattributes", "LICENSE")):
            yield p


def test_no_em_dash_anywhere():
    bad = chr(0x2014)
    hits = [str(p.relative_to(ROOT)) for p in _files() if bad in p.read_text(encoding="utf-8", errors="ignore")]
    assert hits == []


def test_repo_scaffold_present():
    for name in ("README.md", "LICENSE", "pyproject.toml", ".gitattributes", ".github/workflows/ci.yml",
                 "docs/example-report.html"):
        assert (ROOT / name).is_file(), name
