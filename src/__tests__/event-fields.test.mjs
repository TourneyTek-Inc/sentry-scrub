import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, it } from 'vitest';

/**
 * sentry-scrub#15 finding 14: a field added to `ScrubbableEvent` and not
 * scrubbed must fail to compile. Compiles a copy with one such field.
 */
const root = fileURLToPath(new URL('../..', import.meta.url));

function compileWith(field) {
  const dir = mkdtempSync(join(tmpdir(), 'sentry-scrub-'));
  try {
    cpSync(join(root, 'src/rules.ts'), join(dir, 'rules.ts'));
    const source = readFileSync(join(root, 'src/scrubber.ts'), 'utf8');
    const changed = source.replace('export interface ScrubbableEvent {', (line) => `${line}\n  ${field}`);
    expect(changed).not.toBe(source);
    writeFileSync(join(dir, 'scrubber.ts'), changed);
    const options = '--noEmit --strict --skipLibCheck --target ES2021 --module ESNext --moduleResolution Bundler';
    execFileSync(
      process.execPath,
      [join(root, 'node_modules/typescript/bin/tsc'), ...options.split(' '), join(dir, 'scrubber.ts')],
      { encoding: 'utf8' },
    );
    return '';
  } catch (error) {
    if (typeof error.stdout !== 'string') throw error;
    return error.stdout;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

it('an event field with no scrubber does not compile', () => {
  expect(compileWith('')).toBe('');
  expect(compileWith('fingerprint?: unknown;')).toMatch(/'fingerprint' is missing/);
}, 30_000);
