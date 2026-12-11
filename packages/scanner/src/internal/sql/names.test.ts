import { describe, expect, it } from 'vitest';
import { foldIdent, parseQualified, parseRoleList, QNAME, qualifiedKey, quoteIdent } from './names';

describe('identifier folding (B3)', () => {
  it('folds unquoted identifiers to lower case and keeps quoted ones exact', () => {
    expect(foldIdent('Users')).toBe('users');
    expect(foldIdent('"Users"')).toBe('Users');
    expect(foldIdent('"a""b"')).toBe('a"b');
  });

  it('admits non-ASCII characters in unquoted names and folds ASCII only, as PostgreSQL does', () => {
    expect(new RegExp(`^${QNAME}`).exec('public.evaluaciones_desempeño for select')?.[0]).toBe(
      'public.evaluaciones_desempeño',
    );
    expect(parseQualified('public.Evaluación')).toEqual({ schema: 'public', name: 'evaluación' });
    // UTF-8 `downcase_identifier` leaves multibyte characters as written.
    expect(foldIdent('ÑANDÚ')).toBe('ÑandÚ');
  });

  it('parses schema-qualified names, defaulting to public', () => {
    expect(parseQualified('public.T')).toEqual({ schema: 'public', name: 't' });
    expect(parseQualified('T')).toEqual({ schema: 'public', name: 't' });
    expect(parseQualified('Storage . "Objects"')).toEqual({ schema: 'storage', name: 'Objects' });
    expect(parseQualified('"my.schema"."t.x"')).toEqual({ schema: 'my.schema', name: 't.x' });
    expect(qualifiedKey('PUBLIC.Notes')).toBe('public.notes');
  });
});

describe('parseRoleList', () => {
  it('reads a comma list of roles, folding case and the GROUP keyword', () => {
    expect(parseRoleList('anon, Authenticated')).toEqual(['anon', 'authenticated']);
    expect(parseRoleList('group "Admins"')).toEqual(['Admins']);
  });

  it('maps the session-user keywords to postgres', () => {
    expect(parseRoleList('current_user')).toEqual(['postgres']);
  });

  it('rejects anything that is not a plain role list (fail closed)', () => {
    expect(parseRoleList('anon using (true)')).toBeUndefined();
    expect(parseRoleList('')).toBeUndefined();
  });
});

describe('quoteIdent', () => {
  it('quotes only a name that would not read back as itself', () => {
    expect(quoteIdent('feed')).toBe('feed');
    expect(quoteIdent('order_items_2$')).toBe('order_items_2$');
    expect(quoteIdent('Feed')).toBe('"Feed"');
    expect(quoteIdent('my view')).toBe('"my view"');
    expect(quoteIdent('a"b')).toBe('"a""b"');
    expect(quoteIdent('2fa')).toBe('"2fa"');
  });

  it('round-trips through folding', () => {
    for (const name of ['feed', 'Feed', 'my view', 'a"b', 'evaluación', '_x']) {
      expect(foldIdent(quoteIdent(name))).toBe(name);
    }
  });
});
