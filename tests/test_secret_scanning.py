"""Regression checks for accidentally committed secrets."""

import re
import subprocess
from pathlib import Path

SECRET_PATTERNS = (
    re.compile(r"\bNR(?:AA|AK|AL|II|IK|SP)-[A-Za-z0-9._-]{8,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}\b", re.IGNORECASE),
)

ALLOWED_FAKE_MARKERS = (
    "Bearer secret-token",
    "NRAK-[REDACTED]",
    "NRAK-secret",
    "NRAK-test",
    "NRAK-your-api-key",
)


def test_tracked_files_do_not_contain_new_relic_or_bearer_secrets():
    repo_root = Path(__file__).resolve().parents[1]
    result = subprocess.run(["git", "ls-files"], cwd=repo_root, check=True, capture_output=True, text=True)

    findings: list[str] = []
    for relative_path in result.stdout.splitlines():
        if relative_path == "uv.lock":
            continue

        path = repo_root / relative_path
        raw = path.read_bytes()
        if b"\0" in raw:
            continue
        text = raw.decode("utf-8", errors="ignore")
        for pattern in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                value = match.group(0)
                if any(marker in value for marker in ALLOWED_FAKE_MARKERS):
                    continue
                findings.append(f"{relative_path}:{text.count(chr(10), 0, match.start()) + 1}")

    assert findings == []
