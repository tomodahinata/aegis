/**
 * The access delta of the Supabase SQL on two sides that may hold several Supabase projects (a monorepo).
 * Pure: sources in, deltas out.
 */

import { type AccessDelta, type DiffOptions, diffAccess } from '@aegiskit/policy-diff';
import { buildRlsModel, type SqlSource } from '@aegiskit/scanner';
import { supabaseProjectOf } from './discover';

const diffSources = (
  base: readonly SqlSource[],
  head: readonly SqlSource[],
  options: DiffOptions,
): AccessDelta[] => diffAccess(buildRlsModel(base), buildRlsModel(head), options);

function byProject(sources: readonly SqlSource[]): ReadonlyMap<string, readonly SqlSource[]> {
  const projects = new Map<string, SqlSource[]>();
  for (const source of sources) {
    const project = supabaseProjectOf(source.replayPath ?? source.path);
    const files = projects.get(project);
    if (files === undefined) {
      projects.set(project, [source]);
    } else {
      files.push(source);
    }
  }
  return projects;
}

/**
 * With one project per side, the two are compared, wherever each one lives: moving `supabase/` is no change.
 *
 * With several, each is compared with itself. Read as one database, a table or policy of one project stands
 * in for its namesake in another, and opening it there reads as no change. But folders can also share ONE
 * database, where a GRANT in one opens a table whose policies are in another. So the comparison of
 * everything as one database is made as well, and each widening or review that no project reported as
 * severely is kept, without a project.
 */
export function diffProjects(
  base: readonly SqlSource[],
  head: readonly SqlSource[],
  options: DiffOptions,
): AccessDelta[] {
  const whole = diffSources(base, head, options);
  const before = byProject(base);
  const after = byProject(head);
  if (before.size <= 1 && after.size <= 1) {
    return whole;
  }
  const perProject = [...new Set([...before.keys(), ...after.keys()])].sort().flatMap((project) =>
    diffSources(before.get(project) ?? [], after.get(project) ?? [], options).map((delta) => ({
      ...delta,
      project,
    })),
  );
  const reported = new Set(perProject.map((d) => `${d.severity} ${d.fingerprint}`));
  const onlyTogether = whole.filter(
    (d) =>
      (d.kind === 'widening' || d.kind === 'requires-review') &&
      !reported.has(`high ${d.fingerprint}`) &&
      !reported.has(`${d.severity} ${d.fingerprint}`),
  );
  return [...perProject, ...onlyTogether];
}
