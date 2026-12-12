import libperm, { type LinkMode } from '@oorabona/libperm';

const [path, mode] = process.argv.slice(2);

if (path === undefined || (mode !== 'followTarget' && mode !== 'inspectLink')) {
  console.error('Usage: node examples/inspect.mts <path> <followTarget|inspectLink>');
  process.exitCode = 1;
} else {
  try {
    const linkMode: LinkMode = mode;
    const inspection = await libperm.inspect(path, linkMode);
    console.log(JSON.stringify(inspection, (_, value: unknown) =>
      value instanceof Uint8Array ? [...value] : value, 2));
  } catch (error) {
    let code: string = 'Error';
    if (error instanceof Error && 'code' in error && typeof error.code === 'string') {
      code = error.code;
    }
    console.error(code, error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
