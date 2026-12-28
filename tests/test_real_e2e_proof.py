"""Real-world E2E proof: cross-tool file:// vs relative URI dedup, snippets, KEV, and exports."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path


def test_cli_cross_tool_file_uri_dedup_snippets_and_exports(tmp_path: Path) -> None:
    repo = tmp_path / "sample_repo"
    (repo / "src").mkdir(parents=True)
    db_file = repo / "src" / "db.py"
    db_file.write_text(
        "import sqlite3\n\n"
        "def run_query(conn: sqlite3.Connection, uid: str) -> object:\n"
        "    # Vulnerable SQL string interpolation\n"
        "    return conn.execute(f\"SELECT * FROM users WHERE id = '{uid}'\")\n",
        encoding="utf-8",
    )

    semgrep_sarif = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Semgrep", "rules": [{"id": "python.sqli"}]}},
            "results": [{
                "ruleId": "python.sqli",
                "level": "error",
                "message": {"text": "SQL injection in run_query (CWE-89, CVE-2024-1234)"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": "src/db.py"},
                        "region": {"startLine": 5},
                    }
                }],
            }],
        }],
    }
    bandit_sarif = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Bandit", "rules": [{"id": "B608"}]}},
            "results": [{
                "ruleId": "B608",
                "level": "error",
                "message": {"text": "Hardcoded SQL expression (CWE-89, CVE-2024-1234)"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": db_file.resolve().as_uri()},
                        "region": {"startLine": 5},
                    }
                }],
            }],
        }],
    }
    codeql_sarif = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeQL", "rules": [{"id": "py/sql-injection"}]}},
            "results": [{
                "ruleId": "py/sql-injection",
                "level": "error",
                "message": {
                    "text": "Query built from user-controlled source (CWE-89, CVE-2024-1234)"
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": "%SRCROOT%/src/db.py"},
                        "region": {"startLine": 5},
                    }
                }],
            }],
        }],
    }

    s1 = tmp_path / "semgrep.sarif"
    s2 = tmp_path / "bandit.sarif"
    s3 = tmp_path / "codeql.sarif"
    kev = tmp_path / "kev.json"
    out_sarif = tmp_path / "clean.sarif"
    pr_md = tmp_path / "pr.md"
    jira_json = tmp_path / "jira.json"

    s1.write_text(json.dumps(semgrep_sarif), encoding="utf-8")
    s2.write_text(json.dumps(bandit_sarif), encoding="utf-8")
    s3.write_text(json.dumps(codeql_sarif), encoding="utf-8")
    kev.write_text(
        json.dumps({"vulnerabilities": [{"cveID": "CVE-2024-1234", "dateAdded": "2024-05-01"}]}),
        encoding="utf-8",
    )

    cli_bin = Path(__file__).resolve().parents[1] / ".venv" / "bin" / "sariftrim"
    proc = subprocess.run(
        [
            str(cli_bin),
            "merge",
            str(s1),
            str(s2),
            str(s3),
            "--repo-root",
            str(repo),
            "--kev-cache",
            str(kev),
            "--out",
            str(out_sarif),
            "--pr-md",
            str(pr_md),
            "--jira-json",
            str(jira_json),
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["stats"]["total_input"] == 3
    assert payload["stats"]["duplicates_collapsed"] == 2
    assert payload["stats"]["final_count"] == 1

    finding = payload["findings"][0]
    assert finding["norm_path"] == "src/db.py"
    assert sorted(finding["tools"]) == ["Bandit", "CodeQL", "Semgrep"]
    assert finding["in_kev"] is True
    assert finding["snippet"] is not None
    assert "SELECT * FROM users" in json.dumps(finding["snippet"])

    clean_doc = json.loads(out_sarif.read_text(encoding="utf-8"))
    first_res = clean_doc["runs"][0]["results"][0]
    loc_uri = first_res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert loc_uri == "src/db.py"
    assert "src/db.py:5" in pr_md.read_text(encoding="utf-8")
