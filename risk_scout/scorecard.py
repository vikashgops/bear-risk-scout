"""Step 3: OpenSSF Scorecard results from the public Scorecard API.

One request per distinct GitHub repository (roots and dependencies). The API
returns its most recent scan of that repository, which is not necessarily the
commit we pinned; the scan date is recorded with every row so the staleness is
visible in the data.
"""

from __future__ import annotations

import csv
import os
from concurrent.futures import ThreadPoolExecutor

from .http import get_json

SCORECARD = "https://api.securityscorecards.dev/projects/github.com/%s"


def fetch(repo):
    payload = get_json(SCORECARD % repo)
    if not payload:
        return None
    checks = payload.get("checks", []) or []
    return {
        "repo": repo,
        "score": payload.get("score", ""),
        "scan_date": payload.get("date", ""),
        "scorecard_version": (payload.get("scorecard") or {}).get("version", ""),
        "scanned_commit": (payload.get("repo") or {}).get("commit", ""),
        "checks": [(check.get("name", ""), check.get("score", -1)) for check in checks],
    }


def run(out_dir="data", workers=6):
    repos = set()
    with open(os.path.join(out_dir, "repo_map.csv"), newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row["repo"]:
                repos.add(row["repo"])
    ordered = sorted(repos)
    print("scorecard: %d distinct repositories to look up" % len(ordered))

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(fetch, ordered))

    summary_rows = []
    check_rows = []
    unavailable = []
    for repo, result in zip(ordered, results):
        if result is None:
            unavailable.append(repo)
            continue
        conclusive = [score for _, score in result["checks"] if score is not None and score >= 0]
        summary_rows.append({
            "repo": repo,
            "score": result["score"],
            "scan_date": result["scan_date"],
            "scorecard_version": result["scorecard_version"],
            "scanned_commit": result["scanned_commit"],
            "checks_total": len(result["checks"]),
            "checks_conclusive": len(conclusive),
        })
        for name, score in result["checks"]:
            check_rows.append({"repo": repo, "check": name, "score": score})

    with open(os.path.join(out_dir, "scorecard_repos.csv"), "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["repo", "score", "scan_date", "scorecard_version",
                                                "scanned_commit", "checks_total", "checks_conclusive"])
        writer.writeheader()
        writer.writerows(summary_rows)

    with open(os.path.join(out_dir, "scorecard_checks.csv"), "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["repo", "check", "score"])
        writer.writeheader()
        writer.writerows(check_rows)

    with open(os.path.join(out_dir, "scorecard_unavailable.csv"), "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["repo"])
        for repo in unavailable:
            writer.writerow([repo])

    print("scorecard: %d repositories scored, %d with no result in the API"
          % (len(summary_rows), len(unavailable)))
    return summary_rows
