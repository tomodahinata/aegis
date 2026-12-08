import { describe, expect, it } from 'vitest';
import { stripSqlComments } from './mask';
import { isLiteralTrue, parseAlterPolicyTail, parseCreatePolicyTail } from './policy-parse';

describe('parseCreatePolicyTail (anchored header grammar)', () => {
  it('reads every header element in PostgreSQL order', () => {
    expect(
      parseCreatePolicyTail(
        'as restrictive for update to anon, authenticated using (a = 1) with check (b = 2)',
      ),
    ).toEqual({
      restrictive: true,
      command: 'update',
      roles: ['anon', 'authenticated'],
      usingExpr: 'a = 1',
      checkExpr: 'b = 2',
    });
  });

  it('omits command and roles when the statement has none (defaults belong to the caller)', () => {
    expect(parseCreatePolicyTail('using (true)')).toEqual({
      restrictive: false,
      usingExpr: 'true',
    });
  });

  it('B8/B19: reads nothing from text OUTSIDE the header (names and comments are not parsed here)', () => {
    // The caller passes only what follows `ON <table>`; a keyword-laden name never reaches the grammar.
    expect(parseCreatePolicyTail('for select using (true)')?.command).toBe('select');
  });

  it('B24: a clause opener inside a nested expression does not split the header', () => {
    expect(
      parseCreatePolicyTail('for all using ((select true)) with check (x in (select 1))'),
    ).toEqual({
      restrictive: false,
      command: 'all',
      usingExpr: '(select true)',
      checkExpr: 'x in (select 1)',
    });
  });

  it('extracts each clause body over code only: literals, quoted names and comments never cut it', () => {
    expect(parseCreatePolicyTail("for select using (name <> ')')")?.usingExpr).toBe("name <> ')'");
    expect(parseCreatePolicyTail("for select using (note = 'using (x)')")?.usingExpr).toBe(
      "note = 'using (x)'",
    );
    expect(parseCreatePolicyTail('for select using ("using (x)" = 1)')?.usingExpr).toBe(
      '"using (x)" = 1',
    );
    expect(parseCreatePolicyTail('for select using ((a or b) and c)')?.usingExpr).toBe(
      '(a or b) and c',
    );
    // The caller strips comments first, so a `(` in a trailing comment never unbalances the clause.
    expect(
      parseCreatePolicyTail(stripSqlComments('for select using (auth.uid() = user_id) -- a (note'))
        ?.usingExpr,
    ).toBe('auth.uid() = user_id');
    expect(
      parseCreatePolicyTail('for all using (auth.uid() = a) with check (auth.uid() = b)'),
    ).toMatchObject({ usingExpr: 'auth.uid() = a', checkExpr: 'auth.uid() = b' });
    expect(parseCreatePolicyTail('for insert')).toEqual({ restrictive: false, command: 'insert' });
  });

  it('fails closed (undefined) on anything outside the grammar', () => {
    expect(parseCreatePolicyTail('for select using (auth.uid() = user_id')).toBeUndefined();
    expect(parseCreatePolicyTail('for everything using (true)')).toBeUndefined();
    expect(parseCreatePolicyTail('to anon using (true) frobnicate')).toBeUndefined();
    expect(parseCreatePolicyTail('using (true')).toBeUndefined();
    expect(parseCreatePolicyTail('with check (a) using (b)')).toBeUndefined();
  });
});

describe('parseAlterPolicyTail', () => {
  it('reads TO / USING / WITH CHECK', () => {
    expect(parseAlterPolicyTail('to authenticated using (true)')).toEqual({
      roles: ['authenticated'],
      usingExpr: 'true',
    });
  });

  it('rejects CREATE-only header elements (fail closed)', () => {
    expect(parseAlterPolicyTail('for select using (true)')).toBeUndefined();
  });
});

describe('isLiteralTrue', () => {
  it('recognizes only the literal', () => {
    expect(isLiteralTrue(' (true) ')).toBe(true);
    expect(isLiteralTrue('true or false')).toBe(false);
    expect(isLiteralTrue(undefined)).toBe(false);
  });
});
