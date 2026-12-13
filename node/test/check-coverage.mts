import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

type SourceRecord = {
  path: string;
  lines: string[];
};

function sourcePath(path: string): string {
  return process.platform === 'win32' ? path.replace(/^[a-z]:/, (drive) => drive.toUpperCase()) : path;
}

function readReport(file: string, sourceRoot: string): SourceRecord[] {
  const contents = readFileSync(file, 'utf8').trimEnd();
  if (!/(?:^|\n)end_of_record$/.test(contents)) {
    throw new Error(`${file}: incomplete or empty LCOV report`);
  }
  return contents.split(/^end_of_record\r?$/m).slice(0, -1).map((text) => {
    const lines = text.trim().split(/\r?\n/);
    const [source, ...duplicates] = lines.filter((line) => line.startsWith('SF:'));
    if (!source || source === 'SF:' || duplicates.length) {
      throw new Error(`${file}: expected one source path per record`);
    }
    return { path: sourcePath(resolve(sourceRoot, source.slice(3))), lines };
  });
}

function requireRecord(records: SourceRecord[], path: string): SourceRecord {
  const [record, ...duplicates] = records.filter((candidate) => candidate.path === sourcePath(path));
  if (!record || duplicates.length) throw new Error(`Expected one coverage record for ${path}`);
  return record;
}

function counter(record: SourceRecord, tag: string): number {
  const [field, ...duplicates] = record.lines.filter((line) => line.startsWith(`${tag}:`));
  const raw = field?.slice(tag.length + 1) ?? '';
  const value = Number(raw);
  if (duplicates.length || !/^\d+$/.test(raw) || !Number.isSafeInteger(value)) {
    throw new Error(`${record.path}: missing or invalid ${tag} counter`);
  }
  return value;
}

function validateTotals(record: SourceRecord, foundTag: string, hitTag: string, minimumHits = 0): void {
  const found = counter(record, foundTag);
  const hit = counter(record, hitTag);
  if (hit < minimumHits || hit > found) {
    throw new Error(`${record.path}: invalid ${hitTag} relative to ${foundTag}`);
  }
}

const [jsFile, rustFile] = process.argv.slice(2);
if (!jsFile || !rustFile) throw new Error('Expected the JavaScript and Rust LCOV report paths');
const backend = { win32: 'windows', linux: 'linux', darwin: 'macos' }[
  process.platform as 'win32' | 'linux' | 'darwin'
];
if (!backend) throw new Error(`No coverage backend for ${process.platform}`);

const js = readReport(jsFile, resolve('node'));
const facade = requireRecord(js, resolve('node', 'index.cjs'));
if (js.length !== 1) throw new Error('JavaScript coverage must contain only the façade');
for (const [foundTag, hitTag] of [['LF', 'LH'], ['FNF', 'FNH'], ['BRF', 'BRH']] as const) {
  const found = counter(facade, foundTag);
  const hit = counter(facade, hitTag);
  if (found === 0 || hit !== found) {
    throw new Error(`${facade.path}: expected full JavaScript coverage, got ${hit}/${found} for ${hitTag}/${foundTag}`);
  }
}

const rust = readReport(rustFile, process.cwd());
const bridge = requireRecord(rust, resolve('node', 'src', 'lib.rs'));
for (const record of [
  bridge,
  requireRecord(rust, resolve('node', 'src', 'model.rs')),
  requireRecord(rust, resolve('src', `${backend}.rs`)),
]) {
  validateTotals(record, 'LF', 'LH', 1);
  validateTotals(record, 'FNF', 'FNH');
}
// Registration functions run on module load. Match the Rust entry itself.
if (counter(bridge, 'FNH') === 0 ||
    !bridge.lines.some((line) => /^FNDA:[1-9]\d*,(?:.*14)?inspect_native(?:\.llvm\.\d+)?$/.test(line))) {
  throw new Error('Rust coverage has no execution of the Node inspection bridge');
}
