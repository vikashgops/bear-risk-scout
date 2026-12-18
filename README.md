# dependency-risk-map

A small pipeline that measures inherited supply chain risk across npm and PyPI
dependency trees.

An OpenSSF Scorecard score describes a project's own practices: whether it
reviews code, pins dependencies, runs tests, protects its default branch. It
says nothing about the packages that project pulls in. A project can score 9
out of 10 and still depend on a repository nobody maintains. This repository
runs that idea end to end on a fixed sample, following the three questions the
OpenSSF BEAR mentorship project asks:

1. Which Scorecard checks fail most often, and does it differ between
   ecosystems?
2. How often do well-scored projects depend on low-scoring or vulnerable
   packages?
3. Do many projects rely on the same few weak packages?

The findings are in [`report/FINDINGS.md`](report/FINDINGS.md). Every number
there is computed by `risk_scout/analyse.py` from the CSV files in `data/`.

## Method

**Sample.** Twenty npm packages and twenty PyPI packages. Each ecosystem has a
fixed list of candidate packages in `risk_scout/sample.py`; candidates are
ranked by measured download volume (npm's download API for the last week,
pypistats for the last month) and taken in that order. A package with no
dependencies cannot inherit any risk, so candidates whose resolved graph is
empty are skipped and the ranking continues. The candidates, their download
counts and their dependency counts are in `data/sample_candidates.csv`, so the
selection can be checked and repeated.

**Version.** Each root is pinned to one version: the version deps.dev treats as
default, else the newest numeric release. deps.dev only has a resolved graph
for versions it has processed, so when the newest release has none, the newest
older release with a graph is used. The version actually used is in
`data/roots.csv`.

**Dependencies.** Dependency lists come from the deps.dev resolved dependency
graph API (`/v3alpha/systems/{system}/packages/{name}/versions/{version}:dependencies`),
which returns the resolved graph for direct and indirect dependencies. This is
the public data source that SBOM tooling such as Syft feeds into GUAC; this
pipeline does not run Syft itself. Every node is recorded as an edge from the
root to one dependency version, with its package URL (purl) and its relation
(`DIRECT` or `INDIRECT`).

**Scores.** The source repository for each package version comes from the
deps.dev version metadata (`SOURCE_REPO` link), normalised to `owner/repo`. Each
distinct repository is looked up once in the public OpenSSF Scorecard API
(`https://api.securityscorecards.dev/projects/github.com/{owner}/{repo}`), and
both the overall score and every check score are stored.

**Advisories.** Every distinct dependency version is checked against the OSV
API with its purl, which matches advisories to that exact version. A second
lookup, per package without a version, records whether the package has any
advisory in OSV at all. Only advisories already public in OSV are used.

**Definitions.** A dependency repository is low-scoring below 4. A root is
well-scored at 7 or above. A Scorecard check fails below 5 of 10, and
inconclusive results (`-1`) are left out of the denominator rather than counted
as failures. A dependency counts as weak when its repository scores below 4 or a
version used here has a public advisory. A root is only compared in the
correlation when it has at least 5 scored dependencies.

## What it found

This is one snapshot, taken on 17 December 2026: 40 roots, 456 dependency
edges, 337 distinct dependency versions, and 234 distinct repositories queried
in the Scorecard API, 190 of which have a scan. The full report, with the
tables, the robustness checks and the limitations, is in
[`report/FINDINGS.md`](report/FINDINGS.md).

**1. Common gaps.** Among the 190 repositories with Scorecard data, the checks
that fail most often are CII-Best-Practices (96.8%), Branch-Protection (90.5%),
Fuzzing (82.0%) and SAST (71.4%). Comparing roots only, the widest gap between
ecosystems in this sample is Fuzzing: 94.4% of the 18 npm roots fail it, against
13.3% of the 15 PyPI roots. With this many roots that is a lead, not a result.

**2. Hidden dependency risk.** Eleven roots had both a Scorecard score and at
least five scored dependencies. The median one had 50% of its scored
dependencies below 4, and all five roots scoring 7 or higher depend on at least
one low-scoring repository. The correlation between a root's own score and the
share of its low-scoring dependencies is -0.01 at that cut-off (permutation
p = 0.99) and -0.94 with six roots at ten dependencies. The sample is too small
for those two numbers to agree, so the honest answer here is that this run
cannot say.

**3. Shared weak points.** 74 dependency repositories count as weak, and they
carry 112 dependency edges across the 40 roots. Six of them are reached by three
or more roots, the widest by four. Half of the weak edges sit in 22 of the 74
weak repositories (29.7%), against 56 of 74 repositories (27.3%) for all
dependency edges, so weak edges are about as spread out as dependency edges in
general rather than concentrated in a few shared packages.

**What is missing.** 44 of the 234 repositories queried have no Scorecard scan
at all. 112 of the 456 edges point to a package version with no GitHub
repository, so they carry no score. No dependency version in the sample carries
a public OSV advisory, because the sample pins current releases; 60 of the 330
dependency packages do have an advisory on some version, which is the dimension
this design hides. Each of these gaps is counted in the report instead of being
filled in.

## Layout

```
risk_scout/
  http.py        JSON client with an on-disk cache (.cache/)
  sample.py      step 1: sample the roots and pin a version of each
  deps.py        step 2: resolved dependency graphs and source repositories
  scorecard.py   step 3: OpenSSF Scorecard results per repository
  osv.py         step 4: OSV advisories per version and per package
  analyse.py     step 5: the three questions, plus the generated report
run_pipeline.py  runs the steps in order
data/            collected data (see the table below)
report/          FINDINGS.md, generated from data/
```

## Running it

Python 3.9 or newer, no third-party packages. Network access to deps.dev,
the Scorecard API, OSV, and the two download APIs.

```bash
python run_pipeline.py all
```

Or one step at a time, in this order: `sample`, `deps`, `scorecard`, `osv`,
`analyse`. Each step reads the previous step's CSV files from `data/` and
writes its own.

Every API response is cached under `.cache/` (git-ignored), so a re-run reuses
what was already collected instead of querying the services again. Delete
`.cache/` to collect fresh numbers; the report will then describe that day.

## Data files

| file | contents |
|---|---|
| `data/sample_candidates.csv` | every candidate package, its downloads, dependency count and whether it was selected |
| `data/roots.csv` | the 40 sampled roots with pinned versions |
| `data/repo_map.csv` | package version to GitHub repository |
| `data/dependency_edges.csv` | one row per (root, dependency version) edge |
| `data/scorecard_repos.csv` | overall Scorecard score, scan date and scanned commit per repository |
| `data/scorecard_checks.csv` | one row per (repository, check) |
| `data/scorecard_unavailable.csv` | repositories the Scorecard API has no scan for |
| `data/osv_vulns.csv` | advisory count per dependency version |
| `data/osv_packages.csv` | advisory count per dependency package, any version |
| `data/per_root_summary.csv` | per-root shares used in the correlation |
| `data/weak_shared.csv` | weak dependency repositories and how many roots reach them |
| `data/summary.json` | every number the report uses |
| `data/graph_errors.csv` | roots whose dependency graph could not be resolved |

## What this study does not cover

- The sample is 40 packages chosen by download volume. Popular packages are not
  typical packages, and the candidate list is a judgement call.
- Dependency lists are deps.dev's resolved graphs, not Syft SBOMs, and they say
  nothing about which dependencies the code actually calls.
- OSV matches the exact version only; it does not say whether the vulnerable
  code is reachable.
- Scorecard results are whatever the API last scanned for that repository, which
  is not necessarily the pinned commit. Scan date and scanned commit are
  recorded per row.
- No reachability, no call graphs, no build-time or runtime evidence, no
  ecosystem beyond npm and PyPI, and no historical trend: this is one snapshot.
- Individual dependencies are not named in the report. A low Scorecard score
  describes visible repository practices, not the quality of the code or the
  people maintaining it, and this sample is too small to point at a project
  fairly.

## Licence

MIT. See [LICENSE](LICENSE).
