"""Render public coverage assets from the four reports of one CI run."""

import json
import re
import sys
from html import escape
from pathlib import Path


RUNNERS = {
    'windows-2025': 'Windows',
    'ubuntu-24.04': 'Linux',
    'macos-15': 'macOS Apple Silicon',
    'macos-15-intel': 'macOS Intel',
}
METRICS = {'lines': ('LH', 'LF'), 'functions': ('FNH', 'FNF'), 'branches': ('BRH', 'BRF')}


def read_lcov(path: Path) -> dict[str, list[int]]:
    records = re.split(r'(?m)^end_of_record$', path.read_text(encoding='utf-8').strip())
    if len(records) < 2 or records[-1].strip():
        raise ValueError(f'{path}: expected complete LCOV records')
    totals = {metric: [0, 0] for metric in METRICS}
    for record in records[:-1]:
        lines = record.splitlines()
        sources = [line[3:] for line in lines if line.startswith('SF:')]
        if len(sources) != 1 or not sources[0].strip():
            raise ValueError(f'{path}: expected a source path in each record')
        for metric, tags in METRICS.items():
            counts = [[line[len(tag) + 1:] for line in lines
                       if line.startswith(f'{tag}:')] for tag in tags]
            if metric == 'branches' and counts == [[], []]:
                continue
            if any(len(values) != 1 or not re.fullmatch(r'[0-9]+', values[0]) for values in counts):
                raise ValueError(f'{path}: invalid {metric} counters')
            hit, found = [int(values[0]) for values in counts]
            if hit > found:
                raise ValueError(f'{path}: {metric} hits exceed total')
            totals[metric][0] += hit
            totals[metric][1] += found
    if any(totals[metric][1] == 0 for metric in ('lines', 'functions')):
        raise ValueError(f'{path}: missing coverage data')
    return totals


def percentage(counts: list[int]) -> float:
    hit, found = counts
    return 100 * hit / found


def describe(counts: list[int]) -> str:
    hit, found = counts
    return f'{percentage(counts):.1f}% ({hit}/{found})' if found else 'Unavailable'


def write_badge(path: Path, label: str, value: float) -> None:
    label_width = len(label) * 7 + 12
    text = f'{value:.1f}%'
    width = label_width + 59
    path.write_text(f'''<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="20"
     role="img" aria-label="{escape(label)}: {text}">
  <rect width="{width}" height="20" fill="#165a72" rx="3"/>
  <path fill="#424a53" d="M3 0H{label_width}V20H3Q0 20 0 17V3Q0 0 3 0"/>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,sans-serif" font-size="11">
    <text x="{label_width / 2}" y="14">{escape(label)}</text>
    <text x="{label_width + 29.5}" y="14">{text}</text>
  </g>
</svg>
''', encoding='utf-8')


def checked_run(metadata: Path, commit: str) -> str:
    run = json.loads(metadata.read_text(encoding='utf-8'))
    expected = {
        'path': '.github/workflows/ci.yml', 'event': 'push', 'head_branch': 'main',
        'head_sha': commit, 'status': 'completed', 'conclusion': 'success',
    }
    repository = run.get('head_repository') or {}
    if (repository.get('full_name') != 'oorabona/libperm'
            or any(run.get(key) != value for key, value in expected.items())):
        raise ValueError('Coverage requires a successful main CI run for the checked-out revision')
    run_id = str(run.get('id'))
    if not re.fullmatch(r'[1-9][0-9]*', run_id) or not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError('Expected a valid CI run ID and a commit SHA')
    return run_id


def render(reports: Path, destination: Path, metadata: Path, commit: str) -> None:
    run_id = checked_run(metadata, commit)
    rust = {runner: read_lcov(reports / f'coverage-{runner}' / 'lcov-rust.info') for runner in RUNNERS}
    js = {runner: read_lcov(reports / f'coverage-{runner}' / 'lcov-js.info') for runner in RUNNERS}
    destination.mkdir(parents=True, exist_ok=True)
    write_badge(destination / 'rust-windows.svg', 'Rust Windows', percentage(rust['windows-2025']['lines']))
    write_badge(destination / 'rust-linux.svg', 'Rust Linux', percentage(rust['ubuntu-24.04']['lines']))
    write_badge(destination / 'rust-macos.svg', 'Rust macOS min', min(
        percentage(report['lines']) for runner, report in rust.items() if runner.startswith('macos-')))
    write_badge(destination / 'javascript.svg', 'JS facade min', min(percentage(report['lines']) for report in js.values()))
    rows = '\n'.join(
        f'<tr><th scope="row">{name} · {RUNNERS[runner]}</th>'
        + ''.join(f'<td>{describe(report[metric])}</td>' for metric in METRICS) + '</tr>'
        for name, group in (('Rust', rust), ('JavaScript', js)) for runner, report in group.items()
    )
    (destination / 'index.html').write_text(f'''<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Test coverage · libperm</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font: 1rem/1.5 system-ui, sans-serif; max-width: 62rem; margin: 2rem auto; padding: 0 1rem; }}
  table {{ border-collapse: collapse; width: 100%; }}
  th, td {{ border-bottom: 1px solid GrayText; padding: .5rem; text-align: left; }}
  .results {{ overflow-x: auto; }}
</style>
<body>
  <nav aria-label="API documentation"><a href="../">Node.js</a> · <a href="../rust/libperm/">Rust</a></nav>
  <main>
    <h1>Test coverage</h1>
    <p>Reports from <a href="https://github.com/oorabona/libperm/actions/runs/{run_id}">CI run {run_id}</a>
       at <a href="https://github.com/oorabona/libperm/commit/{commit}"><code>{commit[:12]}</code></a>.</p>
    <p>Rust totals use all LCOV records emitted for each runner, including inline tests.
       Badges show line coverage. The macOS badge uses the lower of the two Rust results.
       The JavaScript badge uses the lowest facade result across all four runners.</p>
    <div class="results" role="region" aria-label="Coverage by runner" tabindex="0">
      <table>
        <thead><tr><th scope="col">Report</th><th scope="col">Lines</th><th scope="col">Functions</th><th scope="col">Branches</th></tr></thead>
        <tbody>{rows}</tbody>
      </table>
    </div>
  </main>
</body>
</html>
''', encoding='utf-8')


if __name__ == '__main__':
    render(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4])
