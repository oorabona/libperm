import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree

from coverage_pages import RUNNERS, read_lcov


REPORT = 'SF:src/model.rs\nLH:7\nLF:10\nFNH:2\nFNF:4\nend_of_record\n'
COMMIT = 'a' * 40
RUN = {
    'id': 12345,
    'path': '.github/workflows/ci.yml',
    'event': 'push',
    'head_branch': 'main',
    'head_sha': COMMIT,
    'status': 'completed',
    'conclusion': 'success',
    'head_repository': {'full_name': 'oorabona/libperm'},
}


def run_renderer(reports: Path, site: Path, metadata: Path) -> subprocess.CompletedProcess[str]:
    script = Path(__file__).with_name('coverage_pages.py')
    return subprocess.run([sys.executable, '-B', str(script), str(reports), str(site),
                           str(metadata), COMMIT], capture_output=True, text=True, check=False)


def js_report(line_hits: int, branch_hits: int) -> str:
    lines = ''.join(f'DA:{i},{int(i <= line_hits)}\n' for i in range(1, 11))
    functions = ''.join(f'FN:{i + 1},f{i}\nFNDA:{int(i < 2)},f{i}\n' for i in range(4))
    branches = ''.join(f'BRDA:{i + 1},0,0,{int(i < branch_hits)}\n' for i in range(2))
    return (f'SF:index.cjs\n{lines}{functions}{branches}LH:{line_hits}\nLF:10\nFNH:2\nFNF:4\n'
            f'BRH:{branch_hits}\nBRF:2\nend_of_record\n')


class CoveragePagesTest(unittest.TestCase):
    def test_badges_use_the_lowest_runner_and_report_exact_revision(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            reports = root / 'reports'
            for runner, rust_hit, js_hit, branch_hit in zip(
                RUNNERS, (7, 8, 9, 5), (6, 9, 8, 7), (0, 1, 2, 1), strict=True
            ):
                path = reports / f'coverage-{runner}'
                path.mkdir(parents=True)
                platform = runner.split('-')[0].replace('ubuntu', 'linux')
                rust = REPORT.replace('src/model.rs', f'src/{platform}.rs').replace('LH:7', f'LH:{rust_hit}')
                if runner == 'windows-2025':
                    rust += 'SF:src/lib.rs\nLH:2\nLF:5\nFNH:1\nFNF:2\nend_of_record\n'
                (path / 'lcov-rust.info').write_text(rust, encoding='utf-8')
                (path / 'lcov-js.info').write_text(js_report(js_hit, branch_hit), encoding='utf-8')

            site = root / 'site'
            metadata = root / 'run.json'
            metadata.write_text(json.dumps(RUN), encoding='utf-8')
            result = run_renderer(reports, site, metadata)
            self.assertEqual(result.returncode, 0, result.stderr)
            for filename, label, value in (
                ('rust-windows.svg', 'Rust Windows', '60.0%'),
                ('rust-linux.svg', 'Rust Linux', '80.0%'),
                ('rust-macos.svg', 'Rust macOS min', '50.0%'),
                ('javascript.svg', 'JS facade min', '60.0%'),
            ):
                svg = ElementTree.parse(site / filename).getroot()
                self.assertEqual(svg.attrib['aria-label'], f'{label}: {value}')
                self.assertEqual([node.text for node in svg.iter('{http://www.w3.org/2000/svg}text')], [label, value])
            page = (site / 'index.html').read_text(encoding='utf-8')
            self.assertIn('href="https://github.com/oorabona/libperm/actions/runs/12345"', page)
            self.assertIn(f'href="https://github.com/oorabona/libperm/commit/{COMMIT}"', page)
            for label, counts, branches in (
                ('Rust · Windows', '60.0% (9/15)', 'Unavailable'),
                ('Rust · Linux', '80.0% (8/10)', 'Unavailable'),
                ('Rust · macOS Apple Silicon', '90.0% (9/10)', 'Unavailable'),
                ('Rust · macOS Intel', '50.0% (5/10)', 'Unavailable'),
                ('JavaScript · Windows', '60.0% (6/10)', '0.0% (0/2)'),
                ('JavaScript · Linux', '90.0% (9/10)', '50.0% (1/2)'),
                ('JavaScript · macOS Apple Silicon', '80.0% (8/10)', '100.0% (2/2)'),
                ('JavaScript · macOS Intel', '70.0% (7/10)', '50.0% (1/2)'),
            ):
                functions = '3/6' if label == 'Rust · Windows' else '2/4'
                self.assertIn(f'<th scope="row">{label}</th><td>{counts}</td>'
                              f'<td>50.0% ({functions})</td><td>{branches}</td>', page)

            for runner in ('ubuntu-24.04', 'macos-15', 'macos-15-intel'):
                report = reports / f'coverage-{runner}/lcov-js.info'
                original = report.read_text(encoding='utf-8')
                report.write_text(js_report(4, 1), encoding='utf-8')
                result = run_renderer(reports, site, metadata)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('JS facade min: 40.0%', (site / 'javascript.svg').read_text(encoding='utf-8'))
                report.write_text(original, encoding='utf-8')

            (reports / 'coverage-macos-15/lcov-rust.info').write_text(
                REPORT.replace('src/model.rs', 'src/macos.rs').replace('LH:7', 'LH:4'), encoding='utf-8'
            )
            result = run_renderer(reports, site, metadata)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('Rust macOS min: 40.0%', (site / 'rust-macos.svg').read_text(encoding='utf-8'))

            report = reports / 'coverage-macos-15-intel/lcov-js.info'
            for old, new, error in (
                ('BRH:1\nBRF:2\n', '', 'invalid branches counters'),
                ('DA:1,1', 'DA:1,00', 'lines totals contradict facade details'),
                ('DA:2,1', 'DA:1,1', 'repeated facade lines details'),
                ('BRDA:2,0,0,0', 'BRDA:1,0,0,0', 'repeated facade branches details'),
                ('FN:1,f0', 'FN:bad', 'malformed function declarations'),
                ('FNDA:1,f1', 'FNDA:1,f0', 'function details do not match declarations'),
            ):
                with self.subTest(error=error):
                    report.write_text(js_report(7, 1).replace(old, new), encoding='utf-8')
                    result = run_renderer(reports, root / 'invalid', metadata)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(error, result.stderr)
                    self.assertFalse((root / 'invalid').exists())
            for missing in ('lcov-js.info', 'lcov-rust.info'):
                report = reports / 'coverage-macos-15-intel' / missing
                report.unlink()
                result = run_renderer(reports, root / 'missing', metadata)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(missing, result.stderr)
                self.assertFalse((root / 'missing').exists())
                if missing == 'lcov-js.info':
                    report.write_text(js_report(7, 1), encoding='utf-8')

    def test_refuses_unrelated_or_unsuccessful_ci_runs_before_reading_reports(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            metadata = root / 'run.json'
            for key, value in (
                ('path', '.github/workflows/docs.yml'), ('head_sha', 'b' * 40),
                ('head_branch', 'feature'), ('event', 'pull_request'), ('conclusion', 'failure'),
                ('head_repository', {'full_name': 'fork/libperm'}),
            ):
                with self.subTest(key=key):
                    metadata.write_text(json.dumps(RUN | {key: value}), encoding='utf-8')
                    result = run_renderer(root / 'reports', root / 'site', metadata)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('requires a successful main CI run for the checked-out revision', result.stderr)
                    self.assertFalse((root / 'site').exists())

    def test_invalid_or_incomplete_counters_cannot_produce_a_badge(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'lcov.info'
            for report in (REPORT.replace('LH:7', 'LH:11'), REPORT.replace('end_of_record', ''),
                           REPORT.replace('src/model.rs', ''), REPORT.replace('LF:10', ''),
                           REPORT.replace('FNH:2', 'FNH:2\nFNH:2'),
                           REPORT.replace('end_of_record', 'BRH:2\nBRF:1\nend_of_record')):
                with self.subTest(report=report):
                    path.write_text(report, encoding='utf-8')
                    with self.assertRaises(ValueError):
                        read_lcov(path)
