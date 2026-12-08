import { readFileSync, statSync } from 'node:fs';

/**
 * The text of `path`, refusing anything that is not a regular file once links are followed. A repository
 * can commit a link to `/dev/stdin` or `/dev/zero`, and reading one, or a FIFO, never ends.
 */
export function readRegularFile(path: string): string {
  if (!statSync(path).isFile()) {
    throw new Error('not a regular file');
  }
  return readFileSync(path, 'utf8');
}
