import { spawnSync } from 'node:child_process';

const platformSuite = process.platform === 'win32' ? 'windows' : 'unix';
const platformCase = process.platform === 'win32'
  ? 'link mode selects the junction or its target'
  : process.platform === 'linux' ? 'posix named qualifier and default ACL state' : 'macos order, masks and native UUID';
const requiredTests = process.platform === 'linux' ? 12 : 11;

const run = spawnSync(process.execPath, [
  '--test', '--test-reporter=tap', 'test/api.test.mts', 'test/refusal.test.mts', `test/${platformSuite}.test.mts`,
], { cwd: new URL('../', import.meta.url), encoding: 'utf8' });

if (run.error) throw run.error;
process.stdout.write(run.stdout);
process.stderr.write(run.stderr);
const testCount = Number(/^# tests (\d+)\r?$/m.exec(run.stdout)?.[1] ?? 0);
const skipped = Number(/^# skipped (\d+)\r?$/m.exec(run.stdout)?.[1] ?? -1);
const todo = Number(/^# todo (\d+)\r?$/m.exec(run.stdout)?.[1] ?? -1);
const platformPassed = run.stdout.split(/\r?\n/).some((line) => /^ok \d+ - (.+)$/.exec(line)?.[1] === platformCase);
if (run.status !== 0 || testCount < requiredTests || skipped !== 0 || todo !== 0 || !platformPassed) {
  console.error('The required Node.js suites did not all execute and pass');
  process.exitCode = 1;
}
