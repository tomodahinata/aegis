import { describe, expect, it } from 'vitest';
import { parseGrant, parseRevoke } from './grant-parse';
import { buildRlsModel } from './model';

describe('parseGrant (B9/B10/B21)', () => {
  it('B10: multi-table targets with folded names', () => {
    expect(parseGrant('grant select, insert on table public.A, "B" to anon')).toEqual({
      kind: 'table',
      privileges: ['select', 'insert'],
      targets: [
        { kind: 'table', schema: 'public', name: 'a' },
        { kind: 'table', schema: 'public', name: 'B', unqualified: true },
      ],
      grantees: ['anon'],
    });
  });

  it('marks a bare name, which the search_path resolves, apart from one written with its schema', () => {
    const targets = (sql: string) => {
      const parsed = parseGrant(sql);
      return parsed.kind === 'table' ? parsed.targets : undefined;
    };
    expect(targets('grant select on v, public.w, "my schema".x, " a.b " to anon')).toEqual([
      { kind: 'table', schema: 'public', name: 'v', unqualified: true },
      { kind: 'table', schema: 'public', name: 'w' },
      { kind: 'table', schema: 'my schema', name: 'x' },
      { kind: 'table', schema: 'public', name: ' a.b ', unqualified: true },
    ]);
    expect(parseRevoke('revoke all on v from anon')).toMatchObject({
      targets: [{ kind: 'table', name: 'v', unqualified: true }],
    });
  });

  it('expands ALL [PRIVILEGES] and reads ALL TABLES IN SCHEMA', () => {
    const g = parseGrant('grant all privileges on all tables in schema public to authenticated');
    expect(g).toMatchObject({ kind: 'table', targets: [{ kind: 'all-tables', schema: 'public' }] });
    expect(g.kind === 'table' && g.privileges).toEqual([
      'select',
      'insert',
      'update',
      'delete',
      'truncate',
      'references',
      'trigger',
      'maintain',
    ]);
  });

  it('counts column privileges as table privileges (the role reaches those rows)', () => {
    expect(parseGrant('grant update (title, body) on public.t to authenticated')).toMatchObject({
      kind: 'table',
      privileges: ['update'],
    });
  });

  it('B10: GRANTED BY / WITH GRANT OPTION never leak into the grantee list', () => {
    expect(
      parseGrant('grant select on t to anon with grant option granted by postgres'),
    ).toMatchObject({ grantees: ['anon'] });
  });

  it('B21: role membership is its own kind', () => {
    expect(parseGrant('grant service_role to authenticated')).toEqual({
      kind: 'membership',
      roles: ['service_role'],
      grantees: ['authenticated'],
    });
  });

  it('routines and non-table objects are classified, not misread as tables', () => {
    expect(parseGrant('grant execute on function public.f(int) to anon')).toMatchObject({
      kind: 'routine',
      grantees: ['anon'],
    });
    expect(parseGrant('grant usage on schema public to anon')).toEqual({ kind: 'other' });
    expect(parseGrant('grant usage, select on sequence s to anon')).toEqual({ kind: 'other' });
  });

  // `ON sequence TO anon` grants on a TABLE named `sequence`: an object-kind keyword is one only when an
  // object name follows it (verified against PostgreSQL). Reading it as a sequence grant dropped a real
  // table grant to anon from the model.
  it('reads an object-kind word with no object name after it as a table name', () => {
    expect(parseGrant('grant select on sequence to anon')).toEqual({
      kind: 'table',
      privileges: ['select'],
      targets: [{ kind: 'table', schema: 'public', name: 'sequence', unqualified: true }],
      grantees: ['anon'],
    });
    expect(parseGrant('grant select on schema to anon')).toMatchObject({
      kind: 'table',
      targets: [{ kind: 'table', schema: 'public', name: 'schema' }],
    });
    expect(parseGrant('grant select on type, public.t to authenticated')).toMatchObject({
      kind: 'table',
      targets: [
        { kind: 'table', schema: 'public', name: 'type' },
        { kind: 'table', schema: 'public', name: 't' },
      ],
    });
    expect(parseGrant('grant select on function to anon')).toMatchObject({
      kind: 'table',
      targets: [{ kind: 'table', schema: 'public', name: 'function' }],
    });
    expect(parseRevoke('revoke select on sequence from anon')).toMatchObject({
      kind: 'table',
      targets: [{ kind: 'table', schema: 'public', name: 'sequence' }],
    });
    // With an object name after it, the keyword names the object kind.
    expect(parseGrant('grant select on sequence public.s to anon')).toEqual({ kind: 'other' });
    expect(parseGrant('grant usage on all sequences in schema public to anon')).toEqual({
      kind: 'other',
    });
    expect(parseGrant('grant execute on function f to anon')).toMatchObject({ kind: 'routine' });
  });

  it('never reads TO / FROM / ON inside a name that continues with `$` or a non-ASCII letter', () => {
    expect(parseGrant('grant select on public.a$to to anon')).toMatchObject({
      kind: 'table',
      targets: [{ kind: 'table', schema: 'public', name: 'a$to' }],
      grantees: ['anon'],
    });
    expect(parseRevoke('revoke select on public.x$from from anon')).toMatchObject({
      kind: 'table',
      targets: [{ kind: 'table', schema: 'public', name: 'x$from' }],
      grantees: ['anon'],
    });
    expect(parseGrant('grant select on public.tablón to anon')).toMatchObject({
      targets: [{ kind: 'table', schema: 'public', name: 'tablón' }],
    });
  });

  it('fails closed on an unreadable grant', () => {
    expect(parseGrant('grant frobnicate on t to anon')).toEqual({ kind: 'unparsed' });
    expect(parseGrant('grant select on t')).toEqual({ kind: 'unparsed' });
  });
});

describe('parseRevoke', () => {
  it('B9: reads the exact privilege set being revoked', () => {
    expect(parseRevoke('revoke update on public.t from authenticated cascade')).toEqual({
      kind: 'table',
      privileges: ['update'],
      targets: [{ kind: 'table', schema: 'public', name: 't' }],
      grantees: ['authenticated'],
    });
  });

  it('GRANT OPTION FOR and membership revokes change no row access', () => {
    expect(parseRevoke('revoke grant option for select on t from anon')).toEqual({
      kind: 'no-access-change',
    });
    expect(parseRevoke('revoke service_role from authenticated')).toEqual({
      kind: 'no-access-change',
    });
  });

  it('fails closed on an unreadable revoke', () => {
    expect(parseRevoke('revoke frobnicate on t from anon')).toEqual({ kind: 'unparsed' });
    expect(parseRevoke('revoke frobnicate (c) on t from anon')).toEqual({ kind: 'unparsed' });
  });

  // PostgreSQL: "if a role has been granted privileges on a table, then revoking the same privileges
  // from individual columns will have no effect". The model folds column GRANTs into table grants, so
  // a column REVOKE must never subtract a table privilege — dropping it keeps the over-approximation.
  it('a column-level revoke never removes a table privilege', () => {
    for (const sql of [
      'revoke select (secret) on public.docs from anon',
      'revoke update (owner), select (secret) on public.docs from anon',
      'revoke all (secret) on public.docs from anon',
      'revoke all privileges (a, b) on public.docs from anon',
    ]) {
      expect(parseRevoke(sql), sql).toEqual({ kind: 'no-access-change' });
    }
  });

  it('a mixed revoke subtracts only its table-level privileges', () => {
    expect(parseRevoke('revoke delete, select (secret) on public.docs from anon')).toEqual({
      kind: 'table',
      privileges: ['delete'],
      targets: [{ kind: 'table', schema: 'public', name: 'docs' }],
      grantees: ['anon'],
    });
    expect(parseRevoke('revoke select, update (c) on t from anon')).toMatchObject({
      kind: 'table',
      privileges: ['select'],
    });
  });

  it('a column-level grant is still counted as the table privilege (over-approximation)', () => {
    expect(parseGrant('grant all (secret) on public.docs to anon')).toMatchObject({
      kind: 'table',
      privileges: expect.arrayContaining(['select', 'update']),
    });
  });
});

describe('GRANT then column-level REVOKE in the access model', () => {
  const model = (sql: string) => buildRlsModel([{ path: '/m/0001.sql', text: sql }]);

  it('keeps the table grant PostgreSQL keeps', () => {
    const m = model(`
      create table public.docs (id uuid primary key, secret text);
      grant select on public.docs to anon;
      revoke select (secret) on public.docs from anon;
    `);
    expect(m.grants).toEqual([
      expect.objectContaining({ table: 'docs', roles: ['anon'], privileges: ['select'] }),
    ]);
  });

  it('keeps every table privilege when a column list follows ALL', () => {
    const m = model(`
      create table public.docs (id uuid primary key, owner uuid, secret text);
      grant select, update on public.docs to anon;
      revoke all (secret) on public.docs from anon;
    `);
    expect(m.grants).toEqual([
      expect.objectContaining({ table: 'docs', privileges: ['select', 'update'] }),
    ]);
  });
});
