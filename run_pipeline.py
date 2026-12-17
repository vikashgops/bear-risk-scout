#!/usr/bin/env python3
"""Run the BEAR risk scout pipeline.

    python run_pipeline.py all

Steps, in order: sample -> deps -> scorecard -> osv -> analyse. Each step reads
the previous step's CSV files from data/ and writes its own, so a single step
can be re-run on its own.
"""

from __future__ import annotations

import argparse
import sys

from risk_scout import analyse, deps, osv, sample, scorecard

STEPS = {
    "sample": lambda: sample.run(),
    "deps": lambda: deps.run(),
    "scorecard": lambda: scorecard.run(),
    "osv": lambda: osv.run(),
    "analyse": lambda: analyse.run(),
}
ORDER = ["sample", "deps", "scorecard", "osv", "analyse"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=ORDER + ["all"])
    arguments = parser.parse_args(argv)
    steps = ORDER if arguments.step == "all" else [arguments.step]
    for name in steps:
        print("== %s" % name)
        STEPS[name]()
    return 0


if __name__ == "__main__":
    sys.exit(main())
