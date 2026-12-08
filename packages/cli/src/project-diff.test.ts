import type { SqlSource } from '@aegiskit/scanner';
import { describe, expect, it } from 'vitest';
import { diffProjects } from './project-diff';

type Files = Readonly<Record<string, string>>;

/** Migrations by project directory, each file one migration. */
const sources = (files: Files): SqlSource[] =>
  Object.entries(files).map(([path, text]) => ({ path: `main:${path}`, text, replayPath: path }));

/** `base`, and `added` on top of it, as one line per delta. */
const diff = (base: Files, added: Files): string[] =>
  diffProjects(sources(base), sources({ ...base, ...added }), {}).map(
    (d) =>
      `${d.project ?? '(together)'} ${d.kind} ${d.severity} ${d.schema}.${d.table} ${d.change.type}`,
  );

const WEB = 'apps/web/supabase/migrations';
const ADMIN = 'apps/admin/supabase/migrations';
const PROFILES = `
  create table public.profiles (id uuid, email text, hidden boolean);
  alter table public.profiles enable row level security;
  grant select on public.profiles to anon, authenticated;`;
const OPEN = 'create policy r on public.profiles for select using (true);';
const TWO_DATABASES = { [`${ADMIN}/0001.sql`]: PROFILES, [`${WEB}/0001.sql`]: PROFILES };

describe('diffProjects', () => {
  it('reports RLS switched off in one project while its namesake in the other keeps it', () => {
    expect(
      diff(TWO_DATABASES, {
        [`${ADMIN}/0002.sql`]: 'alter table public.profiles disable row level security;',
      }),
    ).toContain('apps/admin widening high public.profiles rls-disabled');
  });

  it('reports a policy that opens a table here, though the other project already had the same one', () => {
    expect(
      diff({ ...TWO_DATABASES, [`${ADMIN}/0002.sql`]: OPEN }, { [`${WEB}/0002.sql`]: OPEN }),
    ).toContain('apps/web widening high public.profiles policy-added');
  });

  it('reports a new table without RLS beside a protected one of the same name', () => {
    expect(
      diff(
        { [`${WEB}/0001.sql`]: PROFILES },
        { [`${ADMIN}/0001.sql`]: 'create table public.profiles (id uuid);' },
      ),
    ).toContain('apps/admin widening high public.profiles table-added-without-rls');
  });

  it('keeps what only shows when the folders are read as one database', () => {
    const shared = 'packages/db/supabase/schemas/profiles.sql';
    const base = {
      [`${WEB}/0001.sql`]:
        'create table public.x (id int); alter table public.x enable row level security;',
      [shared]: `${PROFILES} revoke all on public.profiles from anon; ${OPEN}`,
    };
    const rows = diff(
      { ...base, 'zz/supabase/migrations/0001.sql': 'select 1;' },
      { 'zz/supabase/migrations/0002.sql': 'grant select on public.profiles to anon;' },
    );
    expect(rows).toContain('(together) widening high public.profiles grant-added');
  });

  it('one project on each side is one comparison: a moved supabase/ is no change, and no row names a project', () => {
    const at = (dir: string, extra = ''): SqlSource[] =>
      sources({ [`${dir}supabase/migrations/0001.sql`]: `${PROFILES} ${extra}` });
    expect(diffProjects(at(''), at('apps/web/'), {})).toEqual([]);
    const [opened, ...rest] = diffProjects(at(''), at('apps/web/', OPEN), {});
    expect(rest).toEqual([]);
    expect(opened).toMatchObject({ kind: 'widening', severity: 'high' });
    expect(opened).not.toHaveProperty('project');
  });

  it('calls the project at the repository root "."', () => {
    const files = { 'supabase/migrations/0001.sql': PROFILES, [`${WEB}/0001.sql`]: PROFILES };
    expect(diff(files, { 'supabase/migrations/0002.sql': OPEN })).toEqual([
      '. widening high public.profiles policy-added',
    ]);
  });
});
