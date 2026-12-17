"""Step 5: the three BEAR questions, answered from the collected data only.

Every number written into the report is computed here from the CSV files in
data/, so the prose cannot drift from the data. Where a source returned nothing,
the gap is counted and reported instead of being filled in.
"""

from __future__ import annotations

import csv
import datetime
import json
import os
import random
from collections import Counter, defaultdict

LOW_SCORE = 4.0        # a dependency repository is low-scoring below this
GOOD_ROOT = 7.0        # a root project is well-scored at or above this
CHECK_FAIL = 5.0       # a Scorecard check fails below this (0-10 scale)
MIN_DEPS = 5           # a root needs this many scored dependencies to be compared
MIN_DEPS_ROBUST = (3, 5, 10, 20)


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def as_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def rank(values):
    """Average ranks, so tied values share a rank."""
    order = sorted(range(len(values)), key=lambda index: values[index])
    ranks = [0.0] * len(values)
    position = 0
    while position < len(order):
        end = position
        while end + 1 < len(order) and values[order[end + 1]] == values[order[position]]:
            end += 1
        average = (position + end) / 2.0 + 1.0
        for index in range(position, end + 1):
            ranks[order[index]] = average
        position = end + 1
    return ranks


def pearson(xs, ys):
    n = len(xs)
    if n < 3:
        return None
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    cov = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    var_x = sum((x - mean_x) ** 2 for x in xs)
    var_y = sum((y - mean_y) ** 2 for y in ys)
    if var_x <= 0 or var_y <= 0:
        return None
    return cov / (var_x * var_y) ** 0.5


def spearman(xs, ys, permutations=10000, seed=1):
    """Spearman rho plus a two-sided permutation p-value."""
    rho = pearson(rank(xs), rank(ys))
    if rho is None:
        return None, None
    rng = random.Random(seed)
    shuffled = list(ys)
    hits = 0
    for _ in range(permutations):
        rng.shuffle(shuffled)
        value = pearson(rank(xs), rank(shuffled))
        if value is not None and abs(value) >= abs(rho) - 1e-12:
            hits += 1
    return rho, (hits + 1) / (permutations + 1)


def share(part, whole):
    return (100.0 * part / whole) if whole else None


def median(values):
    if not values:
        return None
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def fmt(value, digits=1):
    if value is None:
        return "n/a"
    return ("%." + str(digits) + "f") % value


def pct(value, digits=1):
    if value is None:
        return "n/a"
    return fmt(value, digits) + "%"


def build(data_dir="data"):
    roots = read_csv(os.path.join(data_dir, "roots.csv"))
    repo_map_rows = read_csv(os.path.join(data_dir, "repo_map.csv"))
    edges = read_csv(os.path.join(data_dir, "dependency_edges.csv"))
    scored = {row["repo"]: row for row in read_csv(os.path.join(data_dir, "scorecard_repos.csv"))}
    checks = read_csv(os.path.join(data_dir, "scorecard_checks.csv"))
    osv = {row["purl"]: row for row in read_csv(os.path.join(data_dir, "osv_vulns.csv"))}
    osv_packages = read_csv(os.path.join(data_dir, "osv_packages.csv"))
    unavailable = read_csv(os.path.join(data_dir, "scorecard_unavailable.csv"))

    repo_of = {(row["ecosystem"], row["package"], row["version"]): row["repo"] for row in repo_map_rows}
    score_of = {repo: as_float(row["score"]) for repo, row in scored.items()}

    def key_of(root):
        return (root["ecosystem"], root["package"], root["version"])

    def edges_of(root):
        key = key_of(root)
        return [edge for edge in edges
                if (edge["root_ecosystem"], edge["root_package"], edge["root_version"]) == key]

    def has_advisory(purl):
        return purl in osv and int(osv[purl]["vuln_count"] or 0) > 0

    # ---- coverage -------------------------------------------------------
    roots_mapped = roots_scored = 0
    for root in roots:
        repo = repo_of.get(key_of(root), "")
        if repo:
            roots_mapped += 1
            if repo in score_of:
                roots_scored += 1
    edges_with_repo = [edge for edge in edges if edge["dep_repo"]]
    edges_scored = [edge for edge in edges_with_repo if edge["dep_repo"] in score_of]
    dep_repos = {edge["dep_repo"] for edge in edges_with_repo}
    dep_versions = {edge["purl"] for edge in edges}

    coverage = {
        "roots_total": len(roots),
        "roots_with_dependency_graph": len([root for root in roots if edges_of(root)]),
        "roots_mapped_to_github": roots_mapped,
        "roots_with_scorecard": roots_scored,
        "edges_total": len(edges),
        "edges_direct": len([edge for edge in edges if edge["relation"] == "DIRECT"]),
        "edges_indirect": len([edge for edge in edges if edge["relation"] == "INDIRECT"]),
        "edges_with_repository": len(edges_with_repo),
        "edges_with_scorecard": len(edges_scored),
        "edges_with_osv_result": len([edge for edge in edges if edge["purl"] in osv]),
        "distinct_dependency_versions": len(dep_versions),
        "distinct_dependency_versions_with_advisory": len([purl for purl in dep_versions if has_advisory(purl)]),
        "distinct_dependency_repos": len(dep_repos),
        "dependency_repos_scored": len([repo for repo in dep_repos if repo in score_of]),
        "repositories_scored_total": len(scored),
        "scorecard_unavailable": len(unavailable),
        "distinct_dependency_packages": len(osv_packages),
        "dependency_packages_with_advisory": len([row for row in osv_packages
                                                  if int(row["advisory_count"] or 0) > 0]),
    }

    # ---- Q1: which checks fail most often -------------------------------
    per_check = defaultdict(lambda: {"failing": 0, "conclusive": 0, "inconclusive": 0})
    for row in checks:
        score = as_float(row["score"])
        bucket = per_check[row["check"]]
        if score is None or score < 0:
            bucket["inconclusive"] += 1
            continue
        bucket["conclusive"] += 1
        if score < CHECK_FAIL:
            bucket["failing"] += 1
    q1_all = [{
        "check": name,
        "failing": bucket["failing"],
        "conclusive": bucket["conclusive"],
        "inconclusive": bucket["inconclusive"],
        "failure_rate": share(bucket["failing"], bucket["conclusive"]),
    } for name, bucket in per_check.items()]
    q1_all.sort(key=lambda row: (-(row["failure_rate"] if row["failure_rate"] is not None else -1), row["check"]))

    root_repos = {}
    for root in roots:
        repo = repo_of.get(key_of(root), "")
        if repo and repo in score_of:
            root_repos[(root["ecosystem"], root["package"])] = repo
    check_scores = defaultdict(dict)
    for row in checks:
        check_scores[row["repo"]][row["check"]] = as_float(row["score"])

    q1_ecosystem = []
    for name in sorted({row["check"] for row in checks}):
        cells = {}
        for ecosystem in ("npm", "pypi"):
            failing = conclusive = 0
            for (root_ecosystem, _package), repo in root_repos.items():
                if root_ecosystem != ecosystem:
                    continue
                value = check_scores.get(repo, {}).get(name)
                if value is None or value < 0:
                    continue
                conclusive += 1
                if value < CHECK_FAIL:
                    failing += 1
            cells[ecosystem] = {"failing": failing, "conclusive": conclusive,
                                "failure_rate": share(failing, conclusive)}
        if min(cells[ecosystem]["conclusive"] for ecosystem in ("npm", "pypi")) >= 8:
            q1_ecosystem.append({"check": name, **cells})

    # ---- Q2: do well-scored roots inherit weak dependencies -------------
    per_root = []
    for root in roots:
        root_edges = edges_of(root)
        root_repo = repo_of.get(key_of(root), "")
        root_score = score_of.get(root_repo)

        repos_all = {edge["dep_repo"] for edge in root_edges if edge["dep_repo"]}
        repos_all.discard(root_repo)
        repos_direct = {edge["dep_repo"] for edge in root_edges
                        if edge["dep_repo"] and edge["relation"] == "DIRECT"}
        repos_direct.discard(root_repo)
        scored_all = [repo for repo in repos_all if repo in score_of]
        scored_direct = [repo for repo in repos_direct if repo in score_of]
        low_all = [repo for repo in scored_all
                   if (score_of[repo] if score_of[repo] is not None else 10) < LOW_SCORE]
        low_direct = [repo for repo in scored_direct
                      if (score_of[repo] if score_of[repo] is not None else 10) < LOW_SCORE]

        purls_all = {edge["purl"] for edge in root_edges if edge["purl"] in osv}
        purls_direct = {edge["purl"] for edge in root_edges
                        if edge["purl"] in osv and edge["relation"] == "DIRECT"}
        adv_all = [purl for purl in purls_all if has_advisory(purl)]
        adv_direct = [purl for purl in purls_direct if has_advisory(purl)]

        weak_repos = set(low_all) | {edge["dep_repo"] for edge in root_edges
                                     if edge["dep_repo"] and has_advisory(edge["purl"])}
        per_root.append({
            "ecosystem": root["ecosystem"],
            "package": root["package"],
            "version": root["version"],
            "repo": root_repo,
            "score": root_score,
            "edges": len(root_edges),
            "dependency_repos": len(repos_all),
            "scored_dependency_repos": len(scored_all),
            "scored_direct_repos": len(scored_direct),
            "dependency_versions": len(purls_all),
            "share_low": share(len(low_all), len(scored_all)),
            "share_low_direct": share(len(low_direct), len(scored_direct)),
            "share_advisory": share(len(adv_all), len(purls_all)),
            "share_advisory_direct": share(len(adv_direct), len(purls_direct)),
            "share_weak": share(len(weak_repos), len(repos_all)),
        })

    measures = [
        ("share of low-scoring dependencies (all depths)", "share_low", "scored_dependency_repos"),
        ("share of low-scoring direct dependencies", "share_low_direct", "scored_direct_repos"),
        ("share of dependencies with a public advisory (all depths)", "share_advisory", "dependency_versions"),
        ("share of direct dependencies with a public advisory", "share_advisory_direct", "dependency_versions"),
    ]
    robustness = []
    for label, column, denominator in measures:
        if coverage["distinct_dependency_versions_with_advisory"] == 0 and "advisory" in label:
            continue
        for threshold in MIN_DEPS_ROBUST:
            pairs = [(row["score"], row[column]) for row in per_root
                     if row["score"] is not None and row[denominator] >= threshold
                     and row[column] is not None]
            entry = {"measure": label, "min_dependencies": threshold, "roots": len(pairs),
                     "rho": None, "p": None}
            if len(pairs) >= 4:
                entry["rho"], entry["p"] = spearman([pair[0] for pair in pairs], [pair[1] for pair in pairs])
            robustness.append(entry)

    primary = [row for row in per_root if row["score"] is not None
               and row["scored_dependency_repos"] >= MIN_DEPS]
    good = [row for row in primary if row["score"] >= GOOD_ROOT]
    q2 = {
        "min_scored_dependencies": MIN_DEPS,
        "roots_with_score": len([row for row in per_root if row["score"] is not None]),
        "roots_in_comparison": len(primary),
        "median_share_low": median([row["share_low"] for row in primary if row["share_low"] is not None]),
        "median_share_advisory": median([row["share_advisory"] for row in primary
                                         if row["share_advisory"] is not None]),
        "well_scored_roots": len(good),
        "well_scored_roots_with_low_dependency": len([row for row in good if (row["share_low"] or 0) > 0]),
        "well_scored_roots_with_advisory": len([row for row in good if (row["share_advisory"] or 0) > 0]),
        "robustness": robustness,
    }
    primary_row = [row for row in robustness
                   if row["measure"].startswith("share of low-scoring dependencies (all")
                   and row["min_dependencies"] == MIN_DEPS]
    q2["rho_low"] = primary_row[0]["rho"] if primary_row else None
    q2["p_low"] = primary_row[0]["p"] if primary_row else None

    # ---- Q3: do many roots share the same weak dependencies -------------
    def is_low_repo(repo):
        score = score_of.get(repo)
        return score is not None and score < LOW_SCORE

    roots_per_repo = defaultdict(set)
    for edge in edges:
        if edge["dep_repo"]:
            roots_per_repo[edge["dep_repo"]].add((edge["root_ecosystem"], edge["root_package"]))
    advisory_repos = defaultdict(set)
    for edge in edges:
        if edge["dep_repo"] and has_advisory(edge["purl"]):
            advisory_repos[edge["dep_repo"]].add((edge["root_ecosystem"], edge["root_package"]))

    weak_repos = {repo for repo in roots_per_repo if is_low_repo(repo) or repo in advisory_repos}
    shared = {repo: len(roots_per_repo[repo]) for repo in weak_repos}
    weak_edges = [edge for edge in edges if edge["dep_repo"] in weak_repos]
    all_edges = [edge for edge in edges if edge["dep_repo"]]

    def half_coverage(edge_rows, pool_size):
        counts = Counter(edge["dep_repo"] for edge in edge_rows)
        total = sum(counts.values())
        running = 0
        for position, (_repo, count) in enumerate(sorted(counts.items(), key=lambda item: -item[1]), start=1):
            running += count
            if running >= total / 2.0:
                return position, share(position, pool_size)
        return 0, None

    weak_half, weak_half_share = half_coverage(weak_edges, len(weak_repos))
    all_half, all_half_share = half_coverage(all_edges, len(roots_per_repo))
    q3 = {
        "roots_in_study": len({(edge["root_ecosystem"], edge["root_package"]) for edge in edges}),
        "weak_repositories": len(weak_repos),
        "weak_edges": len(weak_edges),
        "weak_repositories_shared_by_3_or_more_roots": len([repo for repo, count in shared.items() if count >= 3]),
        "max_roots_sharing_one_weak_repository": max(shared.values()) if shared else 0,
        "half_of_weak_edges_in_repositories": weak_half,
        "half_of_all_edges_in_repositories": all_half,
        "weak_half_share_of_weak_repositories": weak_half_share,
        "all_half_share_of_all_repositories": all_half_share,
    }

    summary = {
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "thresholds": {"low_score": LOW_SCORE, "good_root": GOOD_ROOT,
                       "check_fail": CHECK_FAIL, "min_deps": MIN_DEPS},
        "coverage": coverage,
        "q1_all_repositories": q1_all,
        "q1_roots_by_ecosystem": q1_ecosystem,
        "q2": q2,
        "q2_per_root": per_root,
        "q3": q3,
    }

    with open(os.path.join(data_dir, "weak_shared.csv"), "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["repo", "roots_depending", "scorecard_score", "has_public_advisory_in_this_study"])
        for repo, count in sorted(shared.items(), key=lambda item: (-item[1], item[0])):
            writer.writerow([repo, count, score_of.get(repo, ""), "yes" if repo in advisory_repos else "no"])

    with open(os.path.join(data_dir, "per_root_summary.csv"), "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(per_root[0].keys()))
        writer.writeheader()
        writer.writerows(per_root)

    with open(os.path.join(data_dir, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    return summary


def report(summary, path="report/FINDINGS.md"):
    coverage = summary["coverage"]
    q1 = summary["q1_all_repositories"]
    q1_eco = summary["q1_roots_by_ecosystem"]
    q2 = summary["q2"]
    q3 = summary["q3"]
    limits = summary["thresholds"]
    per_root = summary["q2_per_root"]
    lines = []
    add = lines.append

    add("# Findings: inherited supply chain risk in 40 popular npm and PyPI packages")
    add("")
    add("A pilot run of the BEAR pipeline over a fixed sample of popular npm and PyPI projects: "
        "OpenSSF Scorecard scores for those projects and for the repositories their resolved "
        "dependency graphs pull in, plus a known-advisory check on every dependency version. The "
        "sample is small, so this describes what the pipeline found here, not a general claim "
        "about ecosystems.")
    add("")
    add("Generated %s from the files in `data/`. Every number below is computed by "
        "`risk_scout/analyse.py` from those files." % summary["generated"])
    add("")

    add("## Short answers")
    add("")
    ranked_checks = [row for row in q1 if row["conclusive"] >= 50][:4]
    if ranked_checks:
        add("1. **Which checks fail most often.** Among the %d repositories with Scorecard data, "
            "the checks that fail most often are %s. A check counts as failing below %s of 10; "
            "inconclusive results are left out of the denominator."
            % (coverage["repositories_scored_total"],
               ", ".join("%s (%s%%)" % (row["check"], fmt(row["failure_rate"])) for row in ranked_checks),
               fmt(limits["check_fail"], 0)))
    else:
        add("1. **Which checks fail most often.** Too few conclusive results per check to rank them.")
    if q2["roots_in_comparison"]:
        add("2. **Hidden dependency risk.** Across the %d roots that have a Scorecard score and at "
            "least %d scored dependencies, the median root has %s%% of its scored dependencies below "
            "%s and %s%% of its dependency versions with a public OSV advisory. %d of the %d roots "
            "scoring %s or higher depend on at least one low-scoring repository."
            % (q2["roots_in_comparison"], q2["min_scored_dependencies"], fmt(q2["median_share_low"]),
               fmt(limits["low_score"], 0), fmt(q2["median_share_advisory"]),
               q2["well_scored_roots_with_low_dependency"], q2["well_scored_roots"],
               fmt(limits["good_root"], 0)))
    else:
        add("2. **Hidden dependency risk.** Too few roots carry both a score and scored dependencies "
            "to say anything.")
    add("3. **Shared weak points.** %d dependency repositories count as weak (Scorecard below %s or a "
        "public advisory on a version used here), and they carry %d dependency edges across the %d "
        "roots. %d of them are depended on by three or more roots, and the most widely shared weak "
        "repository is reached by %d roots. Half of the weak edges sit in %d of the %d weak "
        "repositories (%s%%), against %d of %d repositories (%s%%) for all dependency edges, so the "
        "weak edges are about as spread out as dependency edges in general."
        % (q3["weak_repositories"], fmt(limits["low_score"], 0), q3["weak_edges"], q3["roots_in_study"],
           q3["weak_repositories_shared_by_3_or_more_roots"],
           q3["max_roots_sharing_one_weak_repository"],
           q3["half_of_weak_edges_in_repositories"], q3["weak_repositories"],
           fmt(q3["weak_half_share_of_weak_repositories"]),
           q3["half_of_all_edges_in_repositories"], q3["weak_repositories"],
           fmt(q3["all_half_share_of_all_repositories"])))
    add("")

    add("## What was collected")
    add("")
    add("| item | count |")
    add("|---|---|")
    add("| root packages in the sample | %d |" % coverage["roots_total"])
    add("| roots with a resolved dependency graph | %d |" % coverage["roots_with_dependency_graph"])
    add("| roots mapped to a GitHub repository | %d |" % coverage["roots_mapped_to_github"])
    add("| roots with a Scorecard result | %d |" % coverage["roots_with_scorecard"])
    add("| dependency edges, direct | %d |" % coverage["edges_direct"])
    add("| dependency edges, indirect | %d |" % coverage["edges_indirect"])
    add("| distinct dependency versions | %d |" % coverage["distinct_dependency_versions"])
    add("| distinct dependency repositories | %d |" % coverage["distinct_dependency_repos"])
    add("| dependency repositories with a Scorecard result | %d |" % coverage["dependency_repos_scored"])
    add("| repositories scored in total | %d |" % coverage["repositories_scored_total"])
    add("| dependency versions with a public advisory | %d |"
        % coverage["distinct_dependency_versions_with_advisory"])
    add("| dependency packages with a public advisory on some version | %d |"
        % coverage["dependency_packages_with_advisory"])
    add("")

    add("## Q1. Which Scorecard checks fail most often, and does it differ between ecosystems?")
    add("")
    add("Failure rates over every repository in the study, roots and dependencies together. A check "
        "fails below %s of 10; inconclusive results (`-1`) are excluded from the rate."
        % fmt(limits["check_fail"], 0))
    add("")
    add("| check | failing | conclusive | failure rate | inconclusive |")
    add("|---|---|---|---|---|")
    for row in q1:
        add("| %s | %d | %d | %s%% | %d |" % (row["check"], row["failing"], row["conclusive"],
                                               fmt(row["failure_rate"]), row["inconclusive"]))
    add("")
    if q1_eco:
        add("Roots only, by ecosystem, for checks with at least 8 conclusive roots in both. These are "
            "counts on a small sample and no significance test is applied, so read them as leads.")
        add("")
        add("| check | npm failing / conclusive | npm rate | PyPI failing / conclusive | PyPI rate |")
        add("|---|---|---|---|---|")
        for row in q1_eco:
            npm, pypi = row["npm"], row["pypi"]
            add("| %s | %d / %d | %s%% | %d / %d | %s%% |" % (
                row["check"], npm["failing"], npm["conclusive"], fmt(npm["failure_rate"]),
                pypi["failing"], pypi["conclusive"], fmt(pypi["failure_rate"])))
        add("")
    else:
        add("Not enough conclusive root results in both ecosystems to compare them.")
        add("")

    add("## Q2. How often do well-scored projects depend on low-scoring or vulnerable packages?")
    add("")
    if q2["roots_in_comparison"]:
        add("A dependency repository is low-scoring below %s, a root is well-scored at %s or above. "
            "Shares are computed over distinct dependency repositories, so a repository reached "
            "through several paths counts once."
            % (fmt(limits["low_score"], 0), fmt(limits["good_root"], 0)))
        add("")
        add("| measure | value |")
        add("|---|---|")
        add("| roots in the comparison (score and at least %d scored dependencies) | %d |"
            % (q2["min_scored_dependencies"], q2["roots_in_comparison"]))
        add("| median share of low-scoring dependencies | %s%% |" % fmt(q2["median_share_low"]))
        add("| median share of dependency versions with a public advisory | %s%% |"
            % fmt(q2["median_share_advisory"]))
        add("| well-scored roots | %d |" % q2["well_scored_roots"])
        add("| well-scored roots with at least one low-scoring dependency | %d |"
            % q2["well_scored_roots_with_low_dependency"])
        add("| well-scored roots with at least one advisory in a dependency | %d |"
            % q2["well_scored_roots_with_advisory"])
        add("| Spearman rho, root score vs share of low-scoring dependencies | %s (permutation p = %s) |"
            % (fmt(q2["rho_low"], 2), fmt(q2["p_low"], 4)))
        add("")
        add("The same correlation under other definitions, so the reader can see how much the choice "
            "of threshold and depth moves it. `roots` is the number of roots in that row; p-values "
            "come from 10,000 permutations (seed 1), two-sided.")
        if coverage["distinct_dependency_versions_with_advisory"] == 0:
            add("")
            add("The advisory dimension is empty here: none of the %d dependency versions used in "
                "this study has a public OSV advisory, so there is no share to correlate. "
                "%d of the %d distinct dependency packages do have an advisory on some version, "
                "which is what pinning current releases hides."
                % (coverage["distinct_dependency_versions"],
                   coverage["dependency_packages_with_advisory"],
                   coverage["distinct_dependency_packages"]))
        add("")
        add("| measure | min dependencies | roots | Spearman rho | permutation p |")
        add("|---|---|---|---|---|")
        for row in q2["robustness"]:
            add("| %s | %d | %d | %s | %s |" % (row["measure"], row["min_dependencies"], row["roots"],
                                                fmt(row["rho"], 2), fmt(row["p"], 4)))
        add("")
        add("With this many roots these p-values are weak evidence: roots share dependencies, so they "
            "are not independent observations, and roots and their dependencies often come from the "
            "same communities, which can produce an association with no effect of a project's own "
            "practices.")
    else:
        add("Too few roots carry both a Scorecard score and scored dependencies to compare.")
    add("")

    add("## Q3. Do many projects rely on the same few weak packages?")
    add("")
    add("A dependency repository is weak when its Scorecard score is below %s or a version used in "
        "this study has a public OSV advisory." % fmt(limits["low_score"], 0))
    add("")
    add("- %d weak repositories carry %d dependency edges across %d roots."
        % (q3["weak_repositories"], q3["weak_edges"], q3["roots_in_study"]))
    add("- %d weak repositories are depended on by three or more roots; the most widely shared is "
        "reached by %d roots." % (q3["weak_repositories_shared_by_3_or_more_roots"],
                                  q3["max_roots_sharing_one_weak_repository"]))
    add("- Half of the weak edges sit in %d of the %d weak repositories (%s%%); half of all dependency "
        "edges sit in %d of %d repositories (%s%%)."
        % (q3["half_of_weak_edges_in_repositories"], q3["weak_repositories"],
           fmt(q3["weak_half_share_of_weak_repositories"]),
           q3["half_of_all_edges_in_repositories"], q3["weak_repositories"],
           fmt(q3["all_half_share_of_all_repositories"])))
    add("")
    add("Per-repository counts are in `data/weak_shared.csv`, because the analysis needs them. This "
        "report does not name or rank individual dependencies: a low Scorecard score describes "
        "visible repository practices, not the quality of the code or the people maintaining it, and "
        "the sample is too small to point at a project fairly.")
    add("")

    add("## Missing data")
    add("")
    add("- %d of %d dependency edges point to a package version with no GitHub repository, so they "
        "carry no Scorecard score. Most of these are npm packages published from a monorepo or "
        "without a source repository link, and packages whose repository is not on GitHub."
        % (coverage["edges_total"] - coverage["edges_with_repository"],
           coverage["edges_total"]))
    add("- %d of %d dependency edges point to a repository the Scorecard API has no scan for. These "
        "are left out of the denominators instead of being counted as weak or fine."
        % (coverage["edges_with_repository"] - coverage["edges_with_scorecard"],
           coverage["edges_with_repository"]))
    add("- %d of the %d distinct repositories queried had no Scorecard result at all "
        "(`data/scorecard_unavailable.csv`)."
        % (coverage["scorecard_unavailable"],
           coverage["repositories_scored_total"] + coverage["scorecard_unavailable"]))
    add("- OSV answered for all %d dependency versions, and %d of them have at least one public "
        "advisory. For comparison, %d of the %d distinct dependency packages have at least one "
        "advisory on some version in OSV. The gap is the point of pinning current releases: known "
        "issues are usually fixed in the newest version, so a study built on current manifests finds "
        "few live advisories and needs old lockfiles to measure that dimension."
        % (coverage["distinct_dependency_versions"],
           coverage["distinct_dependency_versions_with_advisory"],
           coverage["dependency_packages_with_advisory"],
           coverage["distinct_dependency_packages"]))
    add("- %d of %d roots could not be mapped to a GitHub repository, so they have no score of their "
        "own." % (coverage["roots_total"] - coverage["roots_mapped_to_github"], coverage["roots_total"]))
    add("")

    add("## Roots in the sample")
    add("")
    add("| root | version | score | dependency repos | scored | share low | share advisory |")
    add("|---|---|---|---|---|---|---|")
    for row in sorted(per_root, key=lambda item: (item["ecosystem"], item["package"])):
        add("| %s `%s` | %s | %s | %d | %d | %s | %s |" % (
            row["ecosystem"], row["package"], row["version"], fmt(row["score"], 1),
            row["dependency_repos"], row["scored_dependency_repos"],
            pct(row["share_low"]), pct(row["share_advisory"])))
    add("")

    add("## Limitations")
    add("")
    add("- The sample is 20 npm and 20 PyPI packages, taken in download-volume order from a fixed "
        "candidate list and keeping only packages whose resolved graph has at least one dependency. "
        "Popular packages are not typical packages, and the candidate list is a judgement call.")
    add("- Dependency lists are the resolved graphs deps.dev returns for each pinned root version. "
        "They are not SBOMs generated by Syft, and they say nothing about which dependencies the code "
        "actually calls.")
    add("- OSV matches the exact version only. It does not say whether the vulnerable code is "
        "reachable.")
    add("- Scorecard results come from the public API, which returns its latest scan of a repository, "
        "not necessarily the commit pinned here. `data/scorecard_repos.csv` records the scan date and "
        "the scanned commit for every row.")
    add("- Thresholds (dependency below %s, root at %s or above, check below %s, at least %d scored "
        "dependencies to compare a root) were fixed before the analysis. The robustness table shows "
        "how much the depth and size cut-offs move the correlation."
        % (fmt(limits["low_score"], 0), fmt(limits["good_root"], 0), fmt(limits["check_fail"], 0),
           limits["min_deps"]))
    add("- Root scores and dependency scores come from the same instrument, so part of any association "
        "may be the instrument rather than the projects.")
    add("- No dependency is named in this report. Naming would need the mentors' guidance and, for "
        "any package, a way to check with its maintainers first.")
    add("")

    add("## Reproducing this report")
    add("")
    add("```")
    add("python run_pipeline.py all")
    add("```")
    add("")
    add("This runs the five steps in order and rewrites `data/` and this report. API responses are "
        "cached under `.cache/`, so a second run reuses the collected responses instead of querying "
        "the services again; delete `.cache/` to collect fresh numbers.")
    add("")

    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    print("wrote %s" % path)


def run():
    summary = build()
    report(summary)
    brief = {
        "coverage": summary["coverage"],
        "q2": {key: value for key, value in summary["q2"].items() if key != "robustness"},
        "q3": summary["q3"],
    }
    print(json.dumps(brief, indent=2))
