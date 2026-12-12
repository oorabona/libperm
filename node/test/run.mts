import { spawnSync } from 'node:child_process';

const platformSuite = process.platform === 'win32' ? 'windows' : 'unix';
const platformCase = process.platform === 'win32'
  ? 'legacy follows the target'
  : process.platform === 'linux' ? 'posix named qualifier and default ACL state' : 'macos order, masks and native UUID';
const requiredTests = process.platform === 'win32' ? 11 : process.platform === 'linux' ? 13 : 12;

const run = spawnSync(process.execPath, [
  '--test', '--test-reporter=tap', 'test/api.test.mts', 'test/refusal.test.mts', `test/${platformSuite}.test.mts`,
], { cwd: new URL('../', import.meta.url), encoding: 'utf8' });

if (run.error) throw run.error;
process.stdout.write(run.stdout);
process.stderr.write(run.stderr);
const testCount = Number(/^# tests (\d+)\r?$/m.exec(run.stdout)?.[1] ?? 0);
const skipped = Number(/^# skipped (\d+)\r?$/m.exec(run.stdout)?.[1] ?? -1);
const todo = Number(/^# todo (\d+)\r?$/m.exec(run.stdout)?.[1] ?? -1);
if (run.status !== 0 || testCount < requiredTests || skipped !== 0 || todo !== 0 || !run.stdout.includes(platformCase)) {
  console.error('The required Node.js suites did not all execute and pass');
  process.exitCode = 1;
}
