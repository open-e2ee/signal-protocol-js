/*
 * The snippet runner checks Markdown files listed in the package manifest
 * and the repository documents listed below.
 * `scripts/docs-only-paths.json` lists the files that can skip other checks.
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const REPOSITORY_MARKDOWN_SOURCES = [
  'docs/DEVICE_LIFECYCLE.md',
  'docs/EXAMPLES.md',
  'docs/PREKEY_ARCHITECTURE.md',
  'docs/SIGNAL_RELAY_CONNECTION.md',
  'sealed-sender/README.md',
  'utils/README.md',
];

/** The repository-relative paths of the snippet sources that exist below `root`. */
export function docSnippetSources(root) {
  const packageJson = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  return [
    ...new Set([
      ...packageJson.files.filter((path) => path.endsWith('.md')),
      ...REPOSITORY_MARKDOWN_SOURCES,
    ]),
  ].filter((path) => existsSync(join(root, path)));
}
