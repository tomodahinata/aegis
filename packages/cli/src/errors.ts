/** A caller mistake (bad flag or argument). The CLI entrypoint maps it to EXIT.USAGE (2). */
export class UsageError extends Error {}

/**
 * A directory the scan would have to skip, where skipping could hide what it checks (Supabase SQL, or
 * the whole target). Exit 2: an analysis that silently left it out would read as a clean result.
 */
export class UnreadableDirectoryError extends UsageError {}

/** The `code` of a Node.js system error (`ENOENT`, `EACCES`, …), if it has one. */
export function errnoCode(error: unknown): string | undefined {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === 'string' ? code : undefined;
}
