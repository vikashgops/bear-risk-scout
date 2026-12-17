"""Step 1: choose the sample of root packages and pin one version of each.

The sample is built from a fixed list of candidate packages per ecosystem,
ranked by measured download volume from each registry's own download API, and
cut to the top N. Candidates and their download counts are written to
data/sample_candidates.csv so the selection can be checked and repeated.
"""

from __future__ import annotations

import csv
import os
import time
from .deps import resolve_root
from .http import get_json

DEPS_DEV = "https://api.deps.dev/v3alpha"
NPM_DOWNLOADS = "https://api.npmjs.org/downloads/point/last-week/%s"
PYPI_DOWNLOADS = "https://pypistats.org/api/packages/%s/recent"

NPM_CANDIDATES = [
    "express", "react", "lodash", "axios", "next", "react-dom", "typescript",
    "webpack", "chalk", "debug", "moment", "request", "async", "bluebird",
    "commander", "yargs", "fs-extra", "glob", "minimist", "uuid", "dotenv",
    "eslint", "jest", "mongoose", "socket.io", "vue", "rxjs", "zod",
    "tailwindcss", "prettier", "node-fetch", "semver", "cheerio",
    "body-parser", "cors", "jsonwebtoken", "bcrypt", "pg", "redis", "ws",
    "graphql", "prisma", "sequelize", "form-data", "underscore", "ramda",
    "jquery", "bootstrap", "dayjs", "nanoid", "ajv", "postcss", "vite",
    "rollup", "esbuild", "tslib", "clsx", "immer",
]

PYPI_CANDIDATES = [
    "requests", "urllib3", "certifi", "setuptools", "wheel", "numpy", "pandas",
    "flask", "django", "click", "pyyaml", "six", "python-dateutil", "jinja2",
    "markupsafe", "werkzeug", "sqlalchemy", "pydantic", "fastapi", "uvicorn",
    "httpx", "aiohttp", "boto3", "botocore", "pytest", "packaging", "idna",
    "charset-normalizer", "protobuf", "grpcio", "matplotlib", "scipy",
    "scikit-learn", "pillow", "lxml", "beautifulsoup4", "tqdm", "rich",
    "typer", "psutil", "cryptography", "pygments", "filelock", "fsspec",
    "platformdirs", "typing-extensions", "attrs", "tomli", "docutils",
    "openpyxl", "plotly", "seaborn", "statsmodels", "xgboost", "transformers",
]


def npm_downloads(package):
    try:
        payload = get_json(NPM_DOWNLOADS % package)
    except RuntimeError:
        return None, ""
    if not payload:
        return None, ""
    return payload.get("downloads"), "%s..%s" % (payload.get("start"), payload.get("end"))


def pypi_downloads(package):
    try:
        payload = get_json(PYPI_DOWNLOADS % package)
    except RuntimeError:
        return None, ""
    if not payload or "data" not in payload:
        return None, ""
    return payload["data"].get("last_month"), "last 30 days"


def rank(ecosystem, candidates, fetch, per_ecosystem, delay):
    # The registry download APIs are rate limited, so candidates are queried
    # one at a time with a pause between calls.
    results = []
    for position, package in enumerate(candidates):
        if position:
            time.sleep(delay)
        results.append(fetch(package))
    rows = []
    for package, (downloads, window) in zip(candidates, results):
        rows.append({
            "ecosystem": ecosystem,
            "package": package,
            "downloads": downloads if downloads is not None else "",
            "download_window": window,
        })
    ranked = [row for row in rows if row["downloads"] not in ("", None)]
    ranked.sort(key=lambda row: row["downloads"], reverse=True)
    for position, row in enumerate(ranked, start=1):
        row["download_rank"] = position
    selected = ranked[:per_ecosystem]
    return rows, selected


def run(per_ecosystem=20, out_dir="data"):
    os.makedirs(out_dir, exist_ok=True)
    all_candidates = []
    selected = []
    for ecosystem, candidates, fetch, delay in (
        ("npm", NPM_CANDIDATES, npm_downloads, 0.4),
        ("pypi", PYPI_CANDIDATES, pypi_downloads, 1.1),
    ):
        rows, chosen = rank(ecosystem, candidates, fetch, per_ecosystem, delay)
        all_candidates.extend(rows)
        selected.extend(chosen)

    # A root with no dependencies cannot inherit any risk, so the sample keeps
    # only packages whose resolved graph has at least one dependency, walking
    # down the download ranking until each ecosystem has its quota.
    def qualify(row):
        version, published, edges, resolved = resolve_root(row["ecosystem"], row["package"])
        row["version"] = version or ""
        row["version_published_at"] = published
        row["dependency_nodes"] = len(edges)
        row["graph_resolved"] = "yes" if resolved else "no"
        return row

    qualified = []
    for ecosystem in ("npm", "pypi"):
        ranked_rows = sorted(
            [row for row in all_candidates if row["ecosystem"] == ecosystem and row.get("download_rank")],
            key=lambda row: row["download_rank"],
        )
        picked = 0
        for row in ranked_rows:
            if picked >= per_ecosystem:
                break
            qualify(row)
            row["selected"] = "yes" if row["dependency_nodes"] > 0 else "no"
            if row["dependency_nodes"] > 0:
                picked += 1
                qualified.append(row)
    selected = qualified

    with open(os.path.join(out_dir, "sample_candidates.csv"), "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["ecosystem", "package", "downloads", "download_window",
                                                "download_rank", "version", "dependency_nodes",
                                                "graph_resolved", "selected"])
        writer.writeheader()
        for row in all_candidates:
            writer.writerow({key: row.get(key, "") for key in writer.fieldnames})

    fieldnames = ["ecosystem", "package", "version", "version_published_at", "downloads",
                  "download_window", "download_rank", "dependency_nodes"]
    with open(os.path.join(out_dir, "roots.csv"), "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in selected:
            writer.writerow({key: row.get(key, "") for key in fieldnames})

    missing = [row for row in selected if not row["version"]]
    print("sample: %d roots selected (%d candidates ranked), %d without a resolvable version"
          % (len(selected), len(all_candidates), len(missing)))
    return selected
