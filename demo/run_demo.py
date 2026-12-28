"""Self-contained local PoC demo for VHS recording (100 findings -> 15 unique new issues)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


def _sarif_doc(tool: str, results: list[dict[str, object]]) -> dict[str, object]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": tool, "version": "1.0.0", "rules": []}},
                "results": results,
            }
        ],
    }


def _result(
    rule_id: str, uri: str, line: int, level: str, msg: str, tags: list[str]
) -> dict[str, object]:
    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": msg},
        "properties": {"tags": tags},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line},
                }
            }
        ],
    }


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="sariftrim-demo-") as tmp:
        root = Path(tmp)
        (root / "src").mkdir()
        (root / "src" / "auth.py").write_text(
            "\n".join(
                [
                    "import sqlite3",
                    "def find_user(conn, user_id):",
                    '    query = f"SELECT * FROM users WHERE id = {user_id}"',
                    "    return conn.execute(query).fetchone()",
                    "# end",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        for idx in range(1, 16):
            (root / "src" / f"svc_{idx}.py").write_text(
                f"def handler_{idx}(x):\n    # vulnerable line\n    return eval(x)\n",
                encoding="utf-8",
            )

        semgrep_res: list[dict[str, object]] = []
        trivy_res: list[dict[str, object]] = []
        betterleaks_res: list[dict[str, object]] = []

        # 15 unique issues + 35 duplicates across CI runner paths + 50 INFO noise = 100
        semgrep_res.append(
            _result(
                "python.sql-injection",
                "/home/runner/work/app/app/src/auth.py",
                3,
                "error",
                "SQL injection in find_user (CVE-2025-1001)",
                ["CWE-89", "CVE-2025-1001"],
            )
        )
        trivy_res.append(
            _result(
                "trivy.sqli",
                "src/auth.py",
                3,
                "error",
                "Duplicate SQL injection finding from Trivy",
                ["CWE-89", "CVE-2025-1001"],
            )
        )
        for idx in range(2, 16):
            cwe = f"CWE-{78 + idx}"
            semgrep_res.append(
                _result(
                    f"semgrep.rule-{idx}",
                    f"/home/runner/work/app/app/src/svc_{idx}.py",
                    3,
                    "error",
                    f"Unsafe dynamic execution in handler_{idx}",
                    [cwe],
                )
            )
            trivy_res.append(
                _result(
                    f"trivy.rule-{idx}",
                    f"file:///github/workspace/src/svc_{idx}.py",
                    3,
                    "warning",
                    f"Duplicate scanner finding in handler_{idx}",
                    [cwe],
                )
            )
            betterleaks_res.append(
                _result(
                    f"betterleaks.rule-{idx}",
                    f"src/svc_{idx}.py",
                    3,
                    "error",
                    f"Third scanner duplicate in handler_{idx}",
                    [cwe],
                )
            )
        # Add 6 more duplicates to hit 35 duplicates exactly
        for idx in range(2, 8):
            trivy_res.append(
                _result(
                    f"trivy.dup2-{idx}",
                    f"./src/svc_{idx}.py",
                    3,
                    "warning",
                    f"Extra duplicate {idx}",
                    [f"CWE-{78 + idx}"],
                )
            )
        # Add 50 INFO noise findings (total = 15 + 35 + 50 = 100)
        for n in range(50):
            betterleaks_res.append(
                _result(
                    f"info.noise-{n}",
                    f"src/svc_{(n % 15) + 1}.py",
                    1,
                    "note",
                    f"Informational noise #{n}",
                    ["INFO"],
                )
            )

        for name, tool, res in [
            ("semgrep.sarif", "Semgrep", semgrep_res),
            ("trivy.sarif", "Trivy", trivy_res),
            ("betterleaks.sarif", "Betterleaks", betterleaks_res),
        ]:
            (root / name).write_text(json.dumps(_sarif_doc(tool, res)), encoding="utf-8")

        (root / "kev.json").write_text(
            json.dumps(
                {
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2025-1001",
                            "dateAdded": "2026-01-10",
                            "dueDate": "2026-01-31",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        (root / "epss.json").write_text(
            json.dumps({"CVE-2025-1001": 0.94}), encoding="utf-8"
        )

        cmd = [
            sys.executable,
            "-m",
            "sariftrim",
            "merge",
            str(root / "semgrep.sarif"),
            str(root / "trivy.sarif"),
            str(root / "betterleaks.sarif"),
            "--repo-root",
            str(root),
            "--kev-cache",
            str(root / "kev.json"),
            "--epss-cache",
            str(root / "epss.json"),
            "--out",
            str(root / "clean.sarif"),
            "--jira-json",
            str(root / "tickets.json"),
            "--pr-md",
            str(root / "pr.md"),
        ]
        proc = subprocess.run(cmd, check=False)
        tickets = json.loads((root / "tickets.json").read_text(encoding="utf-8"))
        top = tickets[0]
        print(
            f"\nTop Jira ticket: {top['file_path']}:{top['line']} | KEV={top['in_kev']} "
            f"| EPSS={top['epss_score']} | Tools={','.join(top['tools'])} "
            f"| Total tickets={len(tickets)}"
        )
        return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
