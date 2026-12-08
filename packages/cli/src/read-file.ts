import { closeSync, constants, fstatSync, openSync, readFileSync } from 'node:fs';

/**
 * The text of `path`, refusing anything that is not a regular file once links are followed. A repository
 * can commit a link to `/dev/stdin` or `/dev/zero`, and reading one, or a FIFO, never ends. The check is on
 * the open descriptor, so the file cannot be swapped in between; O_NONBLOCK keeps opening a FIFO from waiting.
 */
export function readRegularFile(path: string): string {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    if (!fstatSync(fd).isFile()) {
      throw new Error('not a regular file');
    }
    return readFileSync(fd, 'utf8');
  } finally {
    closeSync(fd);
  }
}
