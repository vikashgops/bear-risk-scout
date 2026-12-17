"""Step 2: dependency graphs and source repositories.

Dependency lists come from the deps.dev resolved dependency graph API, which
returns the full resolved graph (direct and indirect) for a package version and
is the same public data source SBOM tooling such as Syft feeds into GUAC. The
source repository for each package version comes from the deps.dev version
metadata (its SOURCE_REPO link), which is what maps a package to the GitHub
repository that OpenSSF Scorecard scores.
"""

from __future__ import annotations

import csv
import os
import re
from concurrent.futures import ThreadPoolExecutor

from .http import get_json

DEPS_DEV = "https://api.deps.dev/v3alpha"
PURL_TYPES = {"npm": "npm", "pypi": "pypi"}
GITHUB_RE = re.compile(r"(?:[a-z+]+://)?(?:www\.)?github\.com/([^/\s]+)/([^/\s#?]+)", re.I)


def github_slug(url):
    """Normalise a repository URL to 'owner/repo', or return '' when not GitHub."""
    if not url:
        return ""
    match = GITHUB_RE.search(url)
    if not match:
        return ""
    owner, repo = match.group(1), match.group(2)
    repo = repo[:-4] if repo.endswith(".git") else repo
    return ("%s/%s" % (owner, repo)).lower()


def source_repo(ecosystem, package, version):
    """Return (slug, raw_url) for a package version from deps.dev links."""
    payload = get_json(
        "%s/systems/%s/packages/%s/versions/%s" % (DEPS_DEV, ecosystem, package, version)
    )
    if not payload:
        return "", ""
    for link in payload.get("links", []) or []:
        if link.get("label") == "SOURCE_REPO":
            return github_slug(link.get("url")), link.get("url", "")
    return "", ""


def version_candidates(ecosystem, package, limit=8):
    """Versions to try for a root, default version first, then newest first."""
    payload = get_json("%s/systems/%s/packages/%s" % (DEPS_DEV, ecosystem, package))
    if not payload:
        return []
    versions = payload.get("versions", [])

    def is_release(entry):
        # Only numeric dotted versions: no npm prerelease ("5.0.0-9") and no
        # PEP 440 dev or release candidate ("1.0.0.dev6").
        return re.fullmatch(r"\d+(\.\d+)*", entry["versionKey"]["version"]) is not None

    releases = [entry for entry in versions if is_release(entry)]
    pool = releases or versions
    default = [entry for entry in pool if entry.get("isDefault")]
    rest = [entry for entry in pool if not entry.get("isDefault")]
    rest.sort(key=lambda entry: entry.get("publishedAt") or "", reverse=True)
    ordered = default + rest
    return [(entry["versionKey"]["version"], entry.get("publishedAt", "")) for entry in ordered[:limit]]


def resolve_root(ecosystem, package, max_versions=6):
    """Return (version, published_at, edges, resolved) for a package.

    deps.dev only has a resolved graph for versions it has processed, so a
    brand-new release can answer "dependencies not found". In that case the
    newest older release that does have a graph is used and recorded.
    """
    for version, published in version_candidates(ecosystem, package, max_versions)[:max_versions]:
        edges, resolved = graph_nodes(ecosystem, package, version)
        if resolved:
            return version, published, edges, True
    return None, "", [], False


def graph_nodes(ecosystem, package, version):
    """Return (edges, resolved). resolved is False when deps.dev has no graph."""
    url = "%s/systems/%s/packages/%s/versions/%s:dependencies" % (
        DEPS_DEV, ecosystem, package, version,
    )
    payload = get_json(url)
    if payload is None:
        return [], False
    edges = []
    for node in payload.get("nodes", []):
        relation = node.get("relation", "")
        if relation == "SELF":
            continue
        key = node.get("versionKey") or {}
        system = key.get("system", "").lower()
        name = key.get("name", "")
        node_version = key.get("version", "")
        if not system or not name:
            continue
        purl = "pkg:%s/%s@%s" % (PURL_TYPES.get(system, system), name, node_version)
        edges.append({
            "dep_system": system,
            "dep_name": name,
            "dep_version": node_version,
            "relation": relation,
            "purl": purl,
            "resolution_error": node.get("errors") or "",
        })
    return edges, True


def dependency_graph(ecosystem, package, version):
    """Return (edges, error) for one root package version."""
    edges, resolved = graph_nodes(ecosystem, package, version)
    if not resolved:
        return [], "graph unavailable"
    return edges, ""


def run(out_dir="data", workers=8):
    roots = []
    with open(os.path.join(out_dir, "roots.csv"), newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            roots.append(row)

    graph_rows = []
    graph_errors = []
    for root in roots:
        if not root["version"]:
            graph_errors.append((root["ecosystem"], root["package"], "no version pinned"))
            continue
        edges, error = dependency_graph(root["ecosystem"], root["package"], root["version"])
        if error:
            graph_errors.append((root["ecosystem"], root["package"], error))
        for edge in edges:
            edge.update({
                "root_ecosystem": root["ecosystem"],
                "root_package": root["package"],
                "root_version": root["version"],
            })
            graph_rows.append(edge)
        print("  graph %s/%s@%s: %d dependency nodes" % (
            root["ecosystem"], root["package"], root["version"], len(edges)))

    # One repo lookup per distinct package version, roots included.
    wanted = set()
    for root in roots:
        if root["version"]:
            wanted.add((root["ecosystem"], root["package"], root["version"]))
    for edge in graph_rows:
        wanted.add((edge["dep_system"], edge["dep_name"], edge["dep_version"]))

    def lookup(item):
        ecosystem, package, version = item
        slug, url = source_repo(ecosystem, package, version)
        return {
            "ecosystem": ecosystem,
            "package": package,
            "version": version,
            "repo": slug,
            "repo_url": url,
        }

    ordered = sorted(wanted)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        repo_rows = list(pool.map(lookup, ordered))
    by_version = {(row["ecosystem"], row["package"], row["version"]): row["repo"] for row in repo_rows}

    with open(os.path.join(out_dir, "repo_map.csv"), "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["ecosystem", "package", "version", "repo", "repo_url"])
        writer.writeheader()
        writer.writerows(repo_rows)

    edge_fields = ["root_ecosystem", "root_package", "root_version", "dep_system", "dep_name",
                   "dep_version", "relation", "purl", "dep_repo", "resolution_error"]
    with open(os.path.join(out_dir, "dependency_edges.csv"), "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=edge_fields)
        writer.writeheader()
        for edge in graph_rows:
            edge["dep_repo"] = by_version.get((edge["dep_system"], edge["dep_name"], edge["dep_version"]), "")
            writer.writerow({key: edge.get(key, "") for key in edge_fields})

    mapped = sum(1 for row in repo_rows if row["repo"])
    print("deps: %d edges, %d distinct package versions, %d mapped to a GitHub repository, %d graph errors"
          % (len(graph_rows), len(repo_rows), mapped, len(graph_errors)))
    with open(os.path.join(out_dir, "graph_errors.csv"), "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["ecosystem", "package", "error"])
        writer.writerows(graph_errors)
    return graph_rows, repo_rows
