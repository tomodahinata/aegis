/**
 * Control characters, plus the Unicode line and paragraph separators: anything that could end an output
 * line, or drive a terminal, inside a name someone else wrote.
 */
// biome-ignore lint/suspicious/noControlCharactersInRegex: finding control characters is this regex's whole job.
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g;

const ESCAPES: Readonly<Record<string, string>> = { '\n': '\\n', '\r': '\\r', '\t': '\\t' };

/**
 * `text` with every control character escaped (`\n` → `\\n`, others as `\\uXXXX`), so a name authored
 * by someone else — a path a PR commits, a quoted SQL identifier — stays on the output line it is
 * printed on. On a line of its own it could forge output: a CI runner parses every log line that starts
 * with `::` as a workflow command, and an escape sequence rewrites what a terminal shows. Text without
 * control characters is returned unchanged.
 */
export function displayText(text: string): string {
  return text.replace(
    CONTROL,
    (c) => ESCAPES[c] ?? `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`,
  );
}
