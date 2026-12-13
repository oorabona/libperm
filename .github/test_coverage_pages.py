import tempfile
import unittest
from pathlib import Path

from coverage_pages import RUNNERS, read_lcov, render


REPORT = 'SF:src/model.rs\nLH:7\nLF:10\nFNH:2\nFNF:4\nend_of_record\n'


class CoveragePagesTest(unittest.TestCase):
    def test_badges_use_the_lowest_runner_and_report_exact_revision(self):
        with tempfile.TemporaryDirectory() as root:
            reports = Path(root) / 'reports'
            for runner in RUNNERS:
                path = reports / f'coverage-{runner}'
                path.mkdir(parents=True)
                rust = REPORT.replace('LH:7', 'LH:5') if runner == 'macos-15-intel' else REPORT
                js = REPORT.replace('LH:7', 'LH:6') if runner == 'ubuntu-24.04' else REPORT
                (path / 'lcov-rust.info').write_text(rust, encoding='utf-8')
                (path / 'lcov-js.info').write_text(js, encoding='utf-8')

            site = Path(root) / 'site'
            commit = 'a' * 40
            render(reports, site, '12345', commit)
            self.assertIn('Rust Windows: 70.0%', (site / 'rust-windows.svg').read_text(encoding='utf-8'))
            self.assertIn('Rust macOS min: 50.0%', (site / 'rust-macos.svg').read_text(encoding='utf-8'))
            self.assertIn('JS facade min: 60.0%', (site / 'javascript.svg').read_text(encoding='utf-8'))
            page = (site / 'index.html').read_text(encoding='utf-8')
            self.assertIn('actions/runs/12345', page)
            self.assertIn(f'commit/{commit}', page)
            self.assertIn('50.0% (2/4)', page)
            self.assertIn('<td>Unavailable</td>', page)

            (reports / 'coverage-macos-15-intel/lcov-js.info').unlink()
            with self.assertRaises(FileNotFoundError):
                render(reports, Path(root) / 'missing', '12345', commit)

    def test_invalid_or_incomplete_counters_cannot_produce_a_badge(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'lcov.info'
            for report in (REPORT.replace('LH:7', 'LH:11'), REPORT.replace('end_of_record', ''),
                           REPORT.replace('FNH:2', 'FNH:2\nFNH:2'), REPORT.replace('LF:10', '')):
                with self.subTest(report=report):
                    path.write_text(report, encoding='utf-8')
                    with self.assertRaises(ValueError):
                        read_lcov(path)
