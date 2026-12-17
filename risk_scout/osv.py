"""Step 4: known public advisories, from OSV.

Two lookups:

* one query per dependency version, using the exact package URL (purl), which
  is what the inherited-risk numbers use;
* one query per distinct dependency package, without a version, which records
  whether the package has any advisory at all in OSV, so a study that pinned
  current releases does not look as if it found nothing at all.

Only advisories already public in OSV are recorded. The pipeline does not look
for new vulnerabilities.
"""

from __future__ import annotations

import csv
import os

from .http import get_json

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
BATCH_SIZE = 500


def query_batch(queries):
    """Run one querybatch call per BATCH_SIZE queries and return vuln ids per query."""
    answers = []
    for start in range(0, len(queries), BATCH_SIZE):
        chunk = queries[start:start + BATCH_SIZE]
        payload = get_json(OSV_BATCH, body={"queries": chunk})
        if payload is None:
            raise RuntimeError("OSV querybatch returned no body for the chunk at %d" % start)
        for entry in payload.get("results", []):
            answers.append(sorted({vuln.get("id", "") for vuln in (entry.get("vulns") or [])}))
        print("  checked %d/%d queries" % (min(start + BATCH_SIZE, len(queries)), len(queries)))
    if len(answers) != len(queries):
        raise RuntimeError("OSV returned %d answers for %d queries" % (len(answers), len(queries)))
    return answers


def run(out_dir="data"):
    purls = set()
    packages = set()
    with open(os.path.join(out_dir, "dependency_edges.csv"), newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if not row["purl"]:
                continue
            purls.add(row["purl"])
            packages.add((row["dep_system"], row["dep_name"]))

    ordered_purls = sorted(purls)
    print("osv: %d distinct dependency versions to check" % len(ordered_purls))
    version_answers = query_batch([{"package": {"purl": purl}} for purl in ordered_purls])

    rows = []
    for purl, vulns in zip(ordered_purls, version_answers):
        rows.append({"purl": purl, "vuln_count": len(vulns), "vuln_ids": ";".join(vulns)})
    with open(os.path.join(out_dir, "osv_vulns.csv"), "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["purl", "vuln_count", "vuln_ids"])
        writer.writeheader()
        writer.writerows(rows)
    flagged = sum(1 for row in rows if row["vuln_count"])
    print("osv: %d of %d dependency versions have at least one public advisory"
          % (flagged, len(rows)))

    ordered_packages = sorted(packages)
    print("osv: %d distinct dependency packages to check without a version" % len(ordered_packages))
    package_queries = [{"package": {"purl": "pkg:%s/%s" % (system, name)}} for system, name in ordered_packages]
    package_answers = query_batch(package_queries)

    package_rows = []
    for (system, name), vulns in zip(ordered_packages, package_answers):
        package_rows.append({"system": system, "package": name,
                             "advisory_count": len(vulns), "advisory_ids": ";".join(vulns)})
    with open(os.path.join(out_dir, "osv_packages.csv"), "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["system", "package", "advisory_count", "advisory_ids"])
        writer.writeheader()
        writer.writerows(package_rows)
    flagged_packages = sum(1 for row in package_rows if row["advisory_count"])
    print("osv: %d of %d dependency packages have at least one advisory in some version"
          % (flagged_packages, len(package_rows)))
    return rows
