#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# Stream `go test -json` output to stdout (keeping build errors, failed test
# logs, and package ok/FAIL summaries) and append a Markdown table of the top
# slowest tests and packages to $GITHUB_STEP_SUMMARY when running in Actions.

import argparse
import collections
import json
import os
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description="Summarize go test -json output.")
    parser.add_argument("--title", default="go test", help="Heading label for the step summary.")
    parser.add_argument("--top", type=int, default=10, help="Number of slowest entries to show.")
    args = parser.parse_args()

    test_output: dict[tuple[str, str], list[str]] = collections.defaultdict(list)
    pkg_output: dict[str, list[str]] = collections.defaultdict(list)
    slow_tests: list[tuple[float, str, str]] = []
    slow_pkgs: list[tuple[float, str]] = []

    for raw in sys.stdin:
        line = raw.rstrip("\r\n")
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            # Build errors or non-JSON diagnostics: pass straight through.
            sys.stdout.write(raw)
            continue

        if not isinstance(ev, dict):
            sys.stdout.write(raw)
            continue

        action = ev.get("Action")
        pkg = ev.get("Package") or ""
        test = ev.get("Test") or ""
        elapsed = ev.get("Elapsed")

        if action == "output":
            out = ev.get("Output") or ""
            if test:
                test_output[(pkg, test)].append(out)
            else:
                pkg_output[pkg].append(out)
        elif action == "fail":
            if test:
                for chunk in test_output.pop((pkg, test), ()):
                    sys.stdout.write(chunk)
                if isinstance(elapsed, (int, float)):
                    slow_tests.append((float(elapsed), pkg, test))
            else:
                for key in [k for k in test_output if k[0] == pkg]:
                    for chunk in test_output.pop(key, ()):
                        sys.stdout.write(chunk)
                for chunk in pkg_output.pop(pkg, ()):
                    sys.stdout.write(chunk)
                if isinstance(elapsed, (int, float)):
                    slow_pkgs.append((float(elapsed), pkg))
        elif action == "pass":
            if test:
                test_output.pop((pkg, test), None)
                if isinstance(elapsed, (int, float)):
                    slow_tests.append((float(elapsed), pkg, test))
            else:
                pkg_output.pop(pkg, None)
                if isinstance(elapsed, (int, float)):
                    slow_pkgs.append((float(elapsed), pkg))
                    sys.stdout.write(f"ok  \t{pkg}\t{elapsed:.3f}s\n")
                else:
                    sys.stdout.write(f"ok  \t{pkg}\n")
        elif action == "skip":
            if test:
                test_output.pop((pkg, test), None)
            else:
                for chunk in pkg_output.pop(pkg, ()):
                    if "[no test files]" in chunk or "[no tests to run]" in chunk:
                        sys.stdout.write(chunk)

    # Flush any unclosed test or package output (for example, panics or timeouts).
    for chunks in test_output.values():
        for chunk in chunks:
            sys.stdout.write(chunk)
    for chunks in pkg_output.values():
        for chunk in chunks:
            sys.stdout.write(chunk)

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path and (slow_tests or slow_pkgs):
        slow_tests.sort(key=lambda item: item[0], reverse=True)
        slow_pkgs.sort(key=lambda item: item[0], reverse=True)
        lines = [f"### Slowest Go tests ({args.title})", ""]
        if slow_tests:
            lines.append("| Elapsed | Package | Test |")
            lines.append("| ---: | --- | --- |")
            for sec, pkg, test in slow_tests[: args.top]:
                short_pkg = pkg.removeprefix("github.com/varlatch/varlatch/go/")
                lines.append(f"| {sec:.2f}s | `{short_pkg}` | `{test}` |")
            lines.append("")
        if slow_pkgs:
            lines.append("| Elapsed | Package |")
            lines.append("| ---: | --- |")
            for sec, pkg in slow_pkgs[: args.top]:
                short_pkg = pkg.removeprefix("github.com/varlatch/varlatch/go/")
                lines.append(f"| {sec:.2f}s | `{short_pkg}` |")
            lines.append("")
        try:
            with open(summary_path, "a", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
        except OSError as exc:
            sys.stderr.write(f"go-test-summary: could not write step summary: {exc}\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
