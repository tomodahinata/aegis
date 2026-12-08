/**
 * GitHub Actions workflow-command encoding. Annotation text is attacker-influenced — a finding message
 * interpolates table, policy, and file names authored by the pull request under review — and the runner
 * parses stdout line by line, so an unescaped newline would let a PR smuggle its own `::command::` (e.g.
 * `::stop-commands::`, a fake `::error::`, or masking). Encoding follows the runner's own rules
 * (actions/toolkit `command.ts`): data escapes `%`, CR, LF; property values additionally `:` and `,`.
 */

export function escapeData(value: string): string {
  return value.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

export function escapeProperty(value: string): string {
  return escapeData(value).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export interface Annotation {
  readonly level: 'error' | 'warning' | 'notice';
  /** Path relative to the repository root, POSIX separators. */
  readonly file: string;
  readonly line: number;
  readonly col: number;
  readonly message: string;
}

/** One `::level file=…,line=…,col=…::message` line (no trailing newline). */
export function formatAnnotation(a: Annotation): string {
  return `::${a.level} file=${escapeProperty(a.file)},line=${a.line},col=${a.col}::${escapeData(a.message)}`;
}
