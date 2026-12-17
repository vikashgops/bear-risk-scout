# Findings: inherited supply chain risk in 40 popular npm and PyPI packages

A pilot run of the BEAR pipeline over a fixed sample of popular npm and PyPI projects: OpenSSF Scorecard scores for those projects and for the repositories their resolved dependency graphs pull in, plus a known-advisory check on every dependency version. The sample is small, so this describes what the pipeline found here, not a general claim about ecosystems.

Generated 2026-12-17T19:35:03+00:00 from the files in `data/`. Every number below is computed by `risk_scout/analyse.py` from those files.

## Short answers

1. **Which checks fail most often.** Among the 190 repositories with Scorecard data, the checks that fail most often are CII-Best-Practices (96.8%), Branch-Protection (90.5%), Fuzzing (82.0%), SAST (71.4%). A check counts as failing below 5 of 10; inconclusive results are left out of the denominator.
2. **Hidden dependency risk.** Across the 11 roots that have a Scorecard score and at least 5 scored dependencies, the median root has 50.0% of its scored dependencies below 4 and 0.0% of its dependency versions with a public OSV advisory. 5 of the 5 roots scoring 7 or higher depend on at least one low-scoring repository.
3. **Shared weak points.** 74 dependency repositories count as weak (Scorecard below 4 or a public advisory on a version used here), and they carry 112 dependency edges across the 40 roots. 6 of them are depended on by three or more roots, and the most widely shared weak repository is reached by 4 roots. Half of the weak edges sit in 22 of the 74 weak repositories (29.7%), against 56 of 74 repositories (27.3%) for all dependency edges, so the weak edges are about as spread out as dependency edges in general.

## What was collected

| item | count |
|---|---|
| root packages in the sample | 40 |
| roots with a resolved dependency graph | 40 |
| roots mapped to a GitHub repository | 38 |
| roots with a Scorecard result | 33 |
| dependency edges, direct | 236 |
| dependency edges, indirect | 220 |
| distinct dependency versions | 337 |
| distinct dependency repositories | 205 |
| dependency repositories with a Scorecard result | 165 |
| repositories scored in total | 190 |
| dependency versions with a public advisory | 0 |
| dependency packages with a public advisory on some version | 60 |

## Q1. Which Scorecard checks fail most often, and does it differ between ecosystems?

Failure rates over every repository in the study, roots and dependencies together. A check fails below 5 of 10; inconclusive results (`-1`) are excluded from the rate.

| check | failing | conclusive | failure rate | inconclusive |
|---|---|---|---|---|
| CII-Best-Practices | 184 | 190 | 96.8% | 0 |
| Branch-Protection | 133 | 147 | 90.5% | 43 |
| Fuzzing | 155 | 189 | 82.0% | 1 |
| SAST | 132 | 185 | 71.4% | 3 |
| Pinned-Dependencies | 105 | 161 | 65.2% | 29 |
| Code-Review | 123 | 190 | 64.7% | 0 |
| Maintained | 113 | 190 | 59.5% | 0 |
| Token-Permissions | 85 | 160 | 53.1% | 30 |
| Signed-Releases | 8 | 18 | 44.4% | 172 |
| CI-Tests | 11 | 33 | 33.3% | 0 |
| Security-Policy | 62 | 190 | 32.6% | 0 |
| Vulnerabilities | 7 | 35 | 20.0% | 0 |
| Dependency-Update-Tool | 1 | 35 | 2.9% | 0 |
| Binary-Artifacts | 2 | 190 | 1.1% | 0 |
| License | 1 | 190 | 0.5% | 0 |
| Contributors | 0 | 33 | 0.0% | 0 |
| Dangerous-Workflow | 0 | 160 | 0.0% | 30 |
| Packaging | 0 | 35 | 0.0% | 155 |

Roots only, by ecosystem, for checks with at least 8 conclusive roots in both. These are counts on a small sample and no significance test is applied, so read them as leads.

| check | npm failing / conclusive | npm rate | PyPI failing / conclusive | PyPI rate |
|---|---|---|---|---|
| Binary-Artifacts | 1 / 18 | 5.6% | 0 / 15 | 0.0% |
| Branch-Protection | 9 / 12 | 75.0% | 6 / 8 | 75.0% |
| CII-Best-Practices | 18 / 18 | 100.0% | 14 / 15 | 93.3% |
| Code-Review | 6 / 18 | 33.3% | 7 / 15 | 46.7% |
| Dangerous-Workflow | 0 / 17 | 0.0% | 0 / 14 | 0.0% |
| Fuzzing | 17 / 18 | 94.4% | 2 / 15 | 13.3% |
| License | 0 / 18 | 0.0% | 0 / 15 | 0.0% |
| Maintained | 6 / 18 | 33.3% | 1 / 15 | 6.7% |
| Pinned-Dependencies | 7 / 17 | 41.2% | 6 / 15 | 40.0% |
| SAST | 11 / 16 | 68.8% | 10 / 15 | 66.7% |
| Security-Policy | 5 / 18 | 27.8% | 3 / 15 | 20.0% |
| Token-Permissions | 6 / 17 | 35.3% | 7 / 14 | 50.0% |

## Q2. How often do well-scored projects depend on low-scoring or vulnerable packages?

A dependency repository is low-scoring below 4, a root is well-scored at 7 or above. Shares are computed over distinct dependency repositories, so a repository reached through several paths counts once.

| measure | value |
|---|---|
| roots in the comparison (score and at least 5 scored dependencies) | 11 |
| median share of low-scoring dependencies | 50.0% |
| median share of dependency versions with a public advisory | 0.0% |
| well-scored roots | 5 |
| well-scored roots with at least one low-scoring dependency | 5 |
| well-scored roots with at least one advisory in a dependency | 0 |
| Spearman rho, root score vs share of low-scoring dependencies | -0.01 (permutation p = 0.9864) |

The same correlation under other definitions, so the reader can see how much the choice of threshold and depth moves it. `roots` is the number of roots in that row; p-values come from 10,000 permutations (seed 1), two-sided.

The advisory dimension is empty here: none of the 337 dependency versions used in this study has a public OSV advisory, so there is no share to correlate. 60 of the 330 distinct dependency packages do have an advisory on some version, which is what pinning current releases hides.

| measure | min dependencies | roots | Spearman rho | permutation p |
|---|---|---|---|---|
| share of low-scoring dependencies (all depths) | 3 | 17 | -0.34 | 0.1815 |
| share of low-scoring dependencies (all depths) | 5 | 11 | -0.01 | 0.9864 |
| share of low-scoring dependencies (all depths) | 10 | 6 | -0.94 | 0.0155 |
| share of low-scoring dependencies (all depths) | 20 | 3 | n/a | n/a |
| share of low-scoring direct dependencies | 3 | 15 | -0.54 | 0.0411 |
| share of low-scoring direct dependencies | 5 | 6 | -0.66 | 0.1725 |
| share of low-scoring direct dependencies | 10 | 2 | n/a | n/a |
| share of low-scoring direct dependencies | 20 | 1 | n/a | n/a |

With this many roots these p-values are weak evidence: roots share dependencies, so they are not independent observations, and roots and their dependencies often come from the same communities, which can produce an association with no effect of a project's own practices.

## Q3. Do many projects rely on the same few weak packages?

A dependency repository is weak when its Scorecard score is below 4 or a version used in this study has a public OSV advisory.

- 74 weak repositories carry 112 dependency edges across 40 roots.
- 6 weak repositories are depended on by three or more roots; the most widely shared is reached by 4 roots.
- Half of the weak edges sit in 22 of the 74 weak repositories (29.7%); half of all dependency edges sit in 56 of 74 repositories (27.3%).

Per-repository counts are in `data/weak_shared.csv`, because the analysis needs them. This report does not name or rank individual dependencies: a low Scorecard score describes visible repository practices, not the quality of the code or the people maintaining it, and the sample is too small to point at a project fairly.

## Missing data

- 112 of 456 dependency edges point to a package version with no GitHub repository, so they carry no Scorecard score. Most of these are npm packages published from a monorepo or without a source repository link, and packages whose repository is not on GitHub.
- 93 of 344 dependency edges point to a repository the Scorecard API has no scan for. These are left out of the denominators instead of being counted as weak or fine.
- 44 of the 234 distinct repositories queried had no Scorecard result at all (`data/scorecard_unavailable.csv`).
- OSV answered for all 337 dependency versions, and 0 of them have at least one public advisory. For comparison, 60 of the 330 distinct dependency packages have at least one advisory on some version in OSV. The gap is the point of pinning current releases: known issues are usually fixed in the newest version, so a study built on current manifests finds few live advisories and needs old lockfiles to measure that dimension.
- 2 of 40 roots could not be mapped to a GitHub repository, so they have no score of their own.

## Roots in the sample

| root | version | score | dependency repos | scored | share low | share advisory |
|---|---|---|---|---|---|---|
| npm `ajv` | 8.20.0 | 4.8 | 4 | 4 | 75.0% | 0.0% |
| npm `axios` | 1.22.0 | 7.4 | 28 | 16 | 68.8% | 0.0% |
| npm `body-parser` | 2.4.0 | 7.9 | 42 | 26 | 53.8% | 0.0% |
| npm `cors` | 2.8.6 | 6.8 | 2 | 2 | 50.0% | 0.0% |
| npm `debug` | 4.4.3 | 2.8 | 1 | 1 | 0.0% | 0.0% |
| npm `esbuild` | 0.28.2 | 3.8 | 0 | 0 | n/a | 0.0% |
| npm `eslint` | 10.17.0 | 6.6 | 51 | 45 | 71.1% | 0.0% |
| npm `express` | 5.3.0 | 8.9 | 67 | 51 | 37.3% | 0.0% |
| npm `form-data` | 4.0.7 | 4.2 | 22 | 12 | 83.3% | 0.0% |
| npm `fs-extra` | 11.4.1 | 5.3 | 3 | 2 | 50.0% | 0.0% |
| npm `glob` | 14.0.9 | 5.8 | 6 | 6 | 16.7% | 0.0% |
| npm `node-fetch` | 3.3.2 | 4.9 | 5 | 2 | 100.0% | 0.0% |
| npm `postcss` | 8.5.35 | 7.6 | 3 | 3 | 33.3% | 0.0% |
| npm `react-dom` | 19.3.1 | n/a | 0 | 0 | n/a | 0.0% |
| npm `rollup` | 4.70.2 | 7.1 | 1 | 1 | 100.0% | 0.0% |
| npm `rxjs` | 7.8.2 | 6.5 | 1 | 1 | 0.0% | 0.0% |
| npm `typescript` | 7.0.2 | n/a | 0 | 0 | n/a | 0.0% |
| npm `vite` | 8.4.2 | 6.8 | 12 | 8 | 50.0% | 0.0% |
| npm `ws` | 6.2.8 | 5.8 | 1 | 0 | n/a | 0.0% |
| npm `yargs` | 18.2.1 | 7.2 | 12 | 12 | 58.3% | 0.0% |
| pypi `aiohttp` | 3.14.5 | 6.7 | 8 | 6 | 0.0% | 0.0% |
| pypi `beautifulsoup4` | 4.15.0 | n/a | 2 | 2 | 0.0% | 0.0% |
| pypi `boto3` | 1.44.23 | 7.4 | 6 | 6 | 16.7% | 0.0% |
| pypi `botocore` | 1.44.23 | 8.0 | 4 | 4 | 25.0% | 0.0% |
| pypi `cryptography` | 51.0.1 | 8.5 | 2 | 2 | 0.0% | 0.0% |
| pypi `fastapi` | 0.168.0 | n/a | 9 | 6 | 0.0% | 0.0% |
| pypi `grpcio` | 1.86.0 | 6.5 | 1 | 1 | 0.0% | 0.0% |
| pypi `httpx` | 0.29.0 | 5.7 | 6 | 6 | 0.0% | 0.0% |
| pypi `jinja2` | 3.1.6 | 5.9 | 1 | 1 | 0.0% | 0.0% |
| pypi `openpyxl` | 3.1.5 | n/a | 0 | 0 | n/a | 0.0% |
| pypi `pandas` | 3.1.2 | 7.8 | 3 | 3 | 0.0% | 0.0% |
| pypi `pydantic` | 2.14.4 | 6.8 | 3 | 2 | 0.0% | 0.0% |
| pypi `pytest` | 9.2.0 | 7.9 | 4 | 3 | 0.0% | 0.0% |
| pypi `python-dateutil` | 4.0.0 | 6.6 | 1 | 1 | 0.0% | 0.0% |
| pypi `requests` | 2.34.2 | 7.7 | 4 | 4 | 0.0% | 0.0% |
| pypi `rich` | 15.0.0 | n/a | 3 | 3 | 33.3% | 0.0% |
| pypi `scipy` | 1.18.1 | 7.0 | 1 | 1 | 0.0% | 0.0% |
| pypi `sqlalchemy` | 2.1.10 | 5.2 | 1 | 1 | 0.0% | 0.0% |
| pypi `uvicorn` | 0.56.0 | n/a | 2 | 2 | 0.0% | 0.0% |
| pypi `wheel` | 0.48.0 | 4.9 | 1 | 1 | 0.0% | 0.0% |

## Limitations

- The sample is 20 npm and 20 PyPI packages, taken in download-volume order from a fixed candidate list and keeping only packages whose resolved graph has at least one dependency. Popular packages are not typical packages, and the candidate list is a judgement call.
- Dependency lists are the resolved graphs deps.dev returns for each pinned root version. They are not SBOMs generated by Syft, and they say nothing about which dependencies the code actually calls.
- OSV matches the exact version only. It does not say whether the vulnerable code is reachable.
- Scorecard results come from the public API, which returns its latest scan of a repository, not necessarily the commit pinned here. `data/scorecard_repos.csv` records the scan date and the scanned commit for every row.
- Thresholds (dependency below 4, root at 7 or above, check below 5, at least 5 scored dependencies to compare a root) were fixed before the analysis. The robustness table shows how much the depth and size cut-offs move the correlation.
- Root scores and dependency scores come from the same instrument, so part of any association may be the instrument rather than the projects.
- No dependency is named in this report. Naming would need the mentors' guidance and, for any package, a way to check with its maintainers first.

## Reproducing this report

```
python run_pipeline.py all
```

This runs the five steps in order and rewrites `data/` and this report. API responses are cached under `.cache/`, so a second run reuses the collected responses instead of querying the services again; delete `.cache/` to collect fresh numbers.
