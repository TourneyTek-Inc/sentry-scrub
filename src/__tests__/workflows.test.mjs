import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

/**
 * sentry-scrub#9 findings 7, 13 and 14: the release job must be able to
 * publish, and only from a tag. Plain JavaScript so it can read the
 * workflow files without Node's types in the TypeScript build.
 */
const read = (path) => readFileSync(new URL(`../../${path}`, import.meta.url), 'utf8');
const release = read('.github/workflows/release.yml');
const ci = read('.github/workflows/ci.yml');
const securityScan = read('.github/workflows/security-scan.yml');

describe('#7 #14 the release job', () => {
  it('runs GitHub-hosted, where npm trusted publishing works', () => {
    const runsOn = release.match(/^\s*runs-on:.*$/gm);
    expect(runsOn?.map((line) => line.trim())).toEqual(['runs-on: ubuntu-latest', 'runs-on: ubuntu-latest']);
  });

  it('runs only for a tag, and always checks the tag against package.json', () => {
    expect(release).not.toContain('workflow_dispatch');
    expect(release).toMatch(/verify tag matches package\.json\n\s+run:/);
  });

  it('checks the npm version without fetching a package', () => {
    expect(release).toContain('sort -V');
    expect(release).not.toContain('npx');
  });

  it('never sets registry-url, which makes npm skip the OIDC exchange', () => {
    expect(release).not.toMatch(/^\s*registry-url:/m);
  });
});

describe('#15 finding 11: the job that can publish', () => {
  const [before, publish] = release.split(/^  publish:$/m);

  it('is the only one that can, and runs no code from the repo or its dependencies', () => {
    expect(before).not.toMatch(/^\s*id-token:/m);
    expect(publish).toMatch(/^    permissions:\n(?:\s*#.*\n)*\s+id-token: write$/m);
    expect(publish).toContain('needs: build');
    expect(publish).not.toMatch(/npm (?:ci|install|run|exec)|actions\/checkout/);
    expect(publish).toMatch(/npm publish \.\/package\/\*\.tgz .*--ignore-scripts/);
  });
});

describe('#15 finding 1: checks', () => {
  it.each([
    ['ci.yml', ci],
    ['security-scan.yml', securityScan],
  ])('%s runs only on GitHub-hosted machines', (_name, workflow) => {
    const runsOn = workflow.match(/^\s*runs-on:.*$/gm);
    expect(runsOn?.map((line) => line.trim())).toEqual(['runs-on: ubuntu-latest']);
  });
});

describe('#13 CI', () => {
  it('is read-only, bounded in time, and cancels superseded PR runs', () => {
    expect(ci).toMatch(/^permissions:\n\s+contents: read/m);
    expect(ci).toMatch(/timeout-minutes: \d+/);
    expect(ci).toMatch(/^concurrency:/m);
  });

  it('tests on Node 24, which the release job publishes with', () => {
    expect(ci).toMatch(/node: \[18, 20, 22, 24\]/);
  });
});
