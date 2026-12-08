#!/usr/bin/env node
/**
 * The `aegis` binary: the process wrapper around `run()` (all behavior lives in `cli.ts`, where it is
 * tested). Exits only after stdout has drained — on macOS a piped stdout is asynchronous, and an
 * immediate `process.exit` can truncate a large SARIF/JSON document mid-write.
 */

import { run } from './cli';
import { EXIT } from './exit';

function exitAfterFlush(code: number): void {
  process.exitCode = code;
  process.stdout.write('', () => process.exit(code));
}

run(process.argv.slice(2)).then(exitAfterFlush, (error: unknown) => {
  // `run` maps every error itself; this is the last-resort guard for a bug in that mapping.
  process.stderr.write(`aegis: ${error instanceof Error ? error.message : String(error)}\n`);
  exitAfterFlush(EXIT.INTERNAL);
});
