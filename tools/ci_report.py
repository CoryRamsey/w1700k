#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Put what `uv run build.py check` did on a GitHub run's own page, where it is read without opening a log.

    tools/ci_report.py LOG [REPORT]

Run by the workflow after `uv run build.py check`, whether that passed or failed. LOG is what it printed;
REPORT is the record tools/test_report.py leaves (default tests/build/report.json).

GitHub lists a run by its jobs and their steps, and `uv run build.py check` is one step: it shows no tests.
This says what they did, in three places. Its own output, which is the step's log on the job's
page: the count, a line for each test module, every skipped test with its reason (they are the
tests that did not run there) and every failed test with the end of what it said. The run's
summary page: the same, as a table. And annotations, which a pull request's checks show: the
count as a notice, each failed test as an error. An annotation is shown under its step's name on
the job's page and under its own title on the run's, so its text says everything by itself.

GitHub shows at most ten error annotations from one step: the first nine failed tests are
annotated and the tenth says how many more there are. The summary has every one. When there is
no record (the run stopped before the tests, or in the middle of one), the end of the log stands
in for it.
"""
import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
SHOWN = 9               # annotations for single tests; one more is kept for "and N more"
DETAIL_MOST = 3000      # the end of a traceback is the part that says what went wrong
LOG_LINES = 40
BAD = ('failed', 'error')


def data(text):
    """Text as a workflow command's message carries it."""
    return text.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')


def value(text):
    """Text as a workflow command's property carries it."""
    return data(text).replace(':', '%3A').replace(',', '%2C')


def cell(text):
    """Text as one cell of a table in the summary holds it."""
    return ' '.join(str(text).split()).replace('|', '\\|')


def named(report, outcomes):
    """The tests with one of these outcomes: (name, what it said)."""
    return [(f'{module["name"]}.{test["group"]}.{test["name"]}'.replace('..', '.').rstrip('.'),
             test.get('detail') or '')
            for module in report.get('modules', []) for test in module.get('tests', [])
            if test.get('outcome') in outcomes]


def counted(report):
    """"605 tests in 110 s: 587 passed, 18 skipped", with only the outcomes that occurred."""
    counts = report.get('counts', {})
    bad = sum(counts.get(key, 0) for key in BAD)
    parts = [f'{number} {word}' for number, word in ((counts.get('passed', 0), 'passed'), (bad, 'failed'),
                                                     (counts.get('skipped', 0), 'skipped')) if number]
    return f'{report.get("total", 0)} tests in {report.get("seconds", 0):.0f} s: ' + (', '.join(parts) or 'none ran')


def annotations(report, log, title=None):
    """The lines that make the annotations."""
    prefix = f'{title}: ' if title else ''
    if report is None:
        tail = '\n'.join(log.splitlines()[-LOG_LINES:]) or 'the run printed nothing'
        return [f'::error title={value(prefix + "build.py check left no record of its tests")}::{data(tail)}']
    tests = named(report, BAD)
    heading = title or report.get('host', 'tests')
    lines = [f'::{"error" if tests else "notice"} title={value(heading)}::{data(counted(report))}']
    lines += [f'::error title={value(prefix + name)}::{data(name + chr(10) + (detail[-DETAIL_MOST:] or "failed"))}'
              for name, detail in tests[:SHOWN - 1]]
    if len(tests) > SHOWN - 1:
        rest = ', '.join(name for name, _ in tests[SHOWN - 1:])
        lines.append(f'::error title={value(f"{prefix}and {len(tests) - SHOWN + 1} more")}::{data(rest[:DETAIL_MOST])}')
    return lines


def plain(report, log):
    """The step's own log: the same as the summary, as text."""
    if report is None:
        return ['build.py check left no record of its tests; the end of what it printed:', '',
                *log.splitlines()[-LOG_LINES:]]
    lines = [f'{counted(report)}   ({report.get("host", "")})', '']
    modules = report.get('modules', [])
    width = max((len(module['name']) for module in modules), default=0)
    for module in modules:
        counts = module.get('counts', {})
        bad = sum(counts.get(key, 0) for key in BAD)
        notes = ', '.join(f'{number} {word}' for number, word in ((bad, 'failed'), (counts.get('skipped', 0), 'skipped'))
                          if number)
        lines.append(f'  {"FAIL" if bad else "ok  "}  {module["name"]:<{width}}  {len(module.get("tests", [])):>4} tests'
                     f'  {module.get("seconds", 0):>6.1f} s  {notes}'.rstrip())
    skipped = named(report, ('skipped',))
    if skipped:
        lines += ['', f'::group::{len(skipped)} skipped, and why']
        lines += [f'  {name}: {" ".join(detail.split())}' for name, detail in skipped]
        lines.append('::endgroup::')
    for name, detail in named(report, BAD):
        lines += ['', f'FAILED {name}', *('    ' + line for line in detail[-DETAIL_MOST:].splitlines())]
    return lines + ['']


def summary(report, log, title=None):
    """The run's summary page, in Markdown."""
    if report is None:
        tail = '\n'.join(log.splitlines()[-LOG_LINES:])
        heading = f'{title}: build.py check left no record of its tests' if title else 'build.py check left no record of its tests'
        return f'### {heading}\n\n```\n{tail}\n```\n'
    heading = f'{title} — {counted(report)}' if title else counted(report)
    shard_meta = f' · shard {report["shard"]}' if report.get('shard') else ''
    parts = [f'### {heading}\n', f'{report.get("host", "")}{shard_meta}\n']
    for name, detail in named(report, BAD):
        parts.append(f'<details open><summary>failed: <code>{name}</code></summary>\n\n'
                     f'```\n{detail[-DETAIL_MOST:]}\n```\n\n</details>\n')
    parts.append('| | module | tests | failed | skipped | seconds | what it tests |\n|---|---|--:|--:|--:|--:|---|')
    for module in report.get('modules', []):
        counts = module.get('counts', {})
        bad = sum(counts.get(key, 0) for key in BAD)
        mark = '❌' if bad else '✅'
        parts.append(f'| {mark} | `{module["name"]}` | {len(module.get("tests", []))} | {bad or ""} | '
                     f'{counts.get("skipped", 0) or ""} | {module.get("seconds", 0):.1f} | {cell(module.get("about", ""))} |')
    skipped = named(report, ('skipped',))
    if skipped:
        by_reason = {}
        for name, detail in skipped:
            by_reason.setdefault(cell(detail), []).append(name)
        parts.append(f'\n<details><summary>{len(skipped)} skipped ({len(by_reason)} distinct reasons)</summary>\n\n'
                     '| count | reason |\n|--:|---|')
        for reason, names in sorted(by_reason.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            parts.append(f'| {len(names)} | {reason} |')
        parts.append('\n| test | reason |\n|---|---|')
        parts += [f'| `{name}` | {cell(detail)} |' for name, detail in skipped]
        parts.append('\n</details>')
    slow_mods = sorted(report.get('modules', []), key=lambda m: -m.get('seconds', 0))[:8]
    if slow_mods and slow_mods[0].get('seconds', 0) >= 1.0:
        parts.append('\n<details><summary>Slowest modules</summary>\n\n| module | tests | seconds |\n|---|--:|--:|')
        for m in slow_mods:
            parts.append(f'| `{m["name"]}` | {len(m.get("tests", []))} | {m.get("seconds", 0):.1f} |')
        parts.append('\n</details>')
    return '\n'.join(parts) + '\n'


def main(argv):
    parser = argparse.ArgumentParser(prog=Path(argv[0]).name if argv else 'ci_report.py',
                                     description='Summarize test_report.py output for GitHub Actions.')
    parser.add_argument('log', help='test run log file')
    parser.add_argument('report', nargs='?', default=str(ROOT / 'tests/build/report.json'),
                        help='report.json path (default: tests/build/report.json)')
    parser.add_argument('--title', default=None, help='optional job/shard heading prefix')
    try:
        args = parser.parse_args(argv[1:])
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    log = Path(args.log)
    path = Path(args.report)
    text = log.read_text(encoding='utf-8', errors='replace') if log.is_file() else ''
    try:
        report = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        report = None
    for line in plain(report, text) + annotations(report, text, title=args.title):
        print(line)
    where = os.environ.get('GITHUB_STEP_SUMMARY')
    if where:
        with open(where, 'a', encoding='utf-8', newline='\n') as page:
            page.write(summary(report, text, title=args.title))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
