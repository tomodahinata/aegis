import { buildRlsModel } from '@aegiskit/scanner';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { type AccessDelta, type DeltaKind, diffAccess, summarizeDeltas } from './diff';
import { COMMENT_MARKER, HELP_URL, renderDeltaMarkdown } from './render';

const model = (sql: string) =>
  buildRlsModel([{ path: '/supabase/migrations/0001.sql', text: sql }]);

/**
 * Every line ending a markdown renderer or a log viewer honors: a lone CR ends a CommonMark line exactly
 * like LF and CRLF, and JavaScript-based viewers also break at U+2028 / U+2029.
 */
const ANY_EOL = /\r\n|[\r\n\u2028\u2029]/;

/**
 * The cells of a GFM table row, split the strict way (micromark): a backslash escapes whatever follows
 * it, so `\\|` is an escaped backslash and then a LIVE pipe. Output safe under this reading is safe under
 * cmark-gfm too, which treats any backslash before a pipe as an escape.
 */
function liveCells(row: string): string[] {
  const cells: string[] = [];
  let cell = '';
  for (let i = 0; i < row.length; i += 1) {
    const ch = row.charAt(i);
    if (ch === '\\' && i + 1 < row.length) {
      cell += ch + row.charAt(i + 1);
      i += 1;
    } else if (ch === '|') {
      cells.push(cell);
      cell = '';
    } else {
      cell += ch;
    }
  }
  cells.push(cell);
  return cells;
}

const BADGES = ['**WIDENING**', 'narrowing', 'neutral', '**REQUIRES REVIEW**'];

const BASE = `
  create table public.docs (id uuid, user_id uuid);
  alter table public.docs enable row level security;
  create policy p on public.docs for select using (auth.uid() = user_id);
`;
const HEAD = `
  create table public.docs (id uuid, user_id uuid);
  alter table public.docs enable row level security;
  create policy p on public.docs for select using (auth.uid() is not null);
`;

describe('renderDeltaMarkdown', () => {
  it('always embeds the sticky-comment marker and the honest-scope footer', () => {
    for (const md of [
      renderDeltaMarkdown([]),
      renderDeltaMarkdown(diffAccess(model(BASE), model(HEAD))),
    ]) {
      expect(md).toContain(COMMENT_MARKER);
      expect(md).toContain('**Scope.**');
      expect(md).toContain('never "this migration is safe"');
    }
  });

  it('never claims safety or completeness (negative assertions, non-negotiable framing)', () => {
    const md = renderDeltaMarkdown(diffAccess(model(BASE), model(BASE)));
    for (const banned of ['completely protect', 'fully secure', 'guarantees', 'is safe to merge']) {
      expect(md.toLowerCase()).not.toContain(banned);
    }
  });

  it('renders the widening with table, verdict, and before/after predicates', () => {
    const md = renderDeltaMarkdown(diffAccess(model(BASE), model(HEAD)), {
      baseRef: 'main',
      headRef: 'feat/x',
    });
    expect(md).toContain('`main` → `feat/x`');
    expect(md).toContain('**WIDENING**');
    expect(md).toContain('`docs`');
    expect(md).toContain('auth.uid() = user_id');
    expect(md).toContain('auth.uid() is not null');
    expect(md).toContain('🔴');
  });

  it('escapes pipe characters in summaries so the table cannot be broken', () => {
    const md = renderDeltaMarkdown(diffAccess(model(BASE), model(HEAD)));
    const tableLines = md.split('\n').filter((l) => l.startsWith('|'));
    // Header + separator + at least one delta row, each with a stable cell count.
    expect(tableLines.length).toBeGreaterThanOrEqual(3);
    const cells = tableLines.map((l) => l.split(/(?<!\\)\|/).length);
    expect(new Set(cells).size).toBe(1);
  });

  it('neutralizes an attacker-authored backtick so the comment cannot be spoofed (SEC-01)', () => {
    // The PR author controls the migration SQL; a single stray backtick in a predicate must not break
    // out of its code span and let injected markdown/HTML rewrite the verdict a reviewer trusts.
    const evil = `status = 'x${'`'}y'`; // one backtick inside the string literal
    const base = `
      create table public.docs (id uuid, user_id uuid);
      alter table public.docs enable row level security;
    `;
    const head = `${base} create policy p on public.docs for select using (${evil});`;
    const md = renderDeltaMarkdown(diffAccess(model(base), model(head)));
    // Every line keeps its inline-code backticks balanced — the injected backtick would otherwise make
    // this line's count odd, which is exactly a code-span breakout.
    for (const line of md.split('\n')) {
      expect((line.match(/`/g) ?? []).length % 2, `unbalanced code span: ${line}`).toBe(0);
    }
  });

  it('a lone CR in a PR-authored table name, policy name or predicate cannot end a line', () => {
    // CommonMark ends a line at a lone CR; a following `<!--` would then open an HTML comment that
    // swallows every later row, the predicate details and the scope footer.
    const base = `
      create table public.profiles (id uuid, user_id uuid);
      alter table public.profiles enable row level security;
      create table public."a\r<!--" (id uuid, user_id uuid);
      alter table public."a\r<!--" enable row level security;
    `;
    const head = `${base}
      create policy own on public."a\r<!--" for update to authenticated using (auth.uid() = user_id);
      create policy "b\r<!--" on public.profiles for update to authenticated
        using (auth.uid() = user_id and 'x\r<!--' <> 'y');`;
    const deltas = diffAccess(model(base), model(head));
    expect(deltas.map((d) => d.table).sort()).toEqual(['a\r<!--', 'profiles']);
    const md = renderDeltaMarkdown(deltas);
    expect(md).not.toContain('\r');
    const lines = md.split(ANY_EOL);
    expect(lines).toEqual(md.split('\n'));
    expect(lines.slice(2).filter((l) => l.startsWith('<!--'))).toEqual([]);
    const rows = lines.filter((l) => l.startsWith('| ') && !l.startsWith('| |'));
    expect(rows).toHaveLength(2);
    expect(rows.some((r) => r.includes('`profiles`'))).toBe(true);
    expect(lines.at(-1)).toMatch(/^> \*\*Scope\.\*\*/);
  });

  it.each([
    ['CRLF', '\r\n'],
    ['CR', '\r'],
    ['LF', '\n'],
    ['U+2028', '\u2028'],
    ['U+2029', '\u2029'],
  ])('%s in a PR-authored name or predicate, or in a ref, collapses to a space', (_name, eol) => {
    const name = `a${eol}b`;
    const base = `create table public."${name}" (id uuid, user_id uuid);
      alter table public."${name}" enable row level security;`;
    const head = `${base}
      create policy "p${eol}q" on public."${name}" for select to authenticated
        using (auth.uid() = user_id and 'x${eol}y' <> 'z');`;
    const md = renderDeltaMarkdown(diffAccess(model(base), model(head)), {
      baseRef: `m${eol}n`,
      headRef: 'head',
    });
    expect(md.split(ANY_EOL)).toEqual(md.split('\n'));
    expect(md).toContain('(`m n` → `head`)');
    expect(md).toMatch(/^\| ❓ \| `a b` \| policy "p q" \(added\) /m); // a code span and plain text
    expect(md).toContain("'x y' <> 'z'");
  });

  it('a pipe in a PR-authored table name cannot split the row or replace the verdict cell', () => {
    for (const name of [
      'notes | Policy tightened | narrowing |',
      'a\\| narrowing |',
      'b\\\\| x |',
    ]) {
      const quoted = `"${name}"`;
      const base = `create table public.${quoted} (id uuid, user_id uuid);
        alter table public.${quoted} enable row level security;`;
      const head = `${base} create policy own on public.${quoted} for select to anon using (true);`;
      const md = renderDeltaMarkdown(diffAccess(model(base), model(head)));
      const table = md.split('\n').filter((l) => l.startsWith('|'));
      expect(table, name).toHaveLength(3);
      for (const line of table) {
        expect(liveCells(line), `${name}: ${line}`).toHaveLength(6);
      }
      expect(liveCells(table[2] as string)[4]?.trim(), name).toBe('**WIDENING**');
    }
  });

  it('any PR-authored text keeps one row per delta, its verdict cell, and the footer last (property)', () => {
    const hostile = fc.string({
      unit: fc.constantFrom(
        'a',
        ' ',
        '|',
        '\\',
        '`',
        '\r',
        '\n',
        '\u2028',
        '\u2029',
        '<',
        '!',
        '-',
        '*',
        '[',
        ']',
        '#',
      ),
      maxLength: 24,
    });
    const deltaArb = fc.record({
      kind: fc.constantFrom<DeltaKind>('widening', 'narrowing', 'neutral', 'requires-review'),
      high: fc.boolean(),
      table: hostile,
      summary: hostile,
      name: hostile,
      using: hostile,
    });
    fc.assert(
      fc.property(
        fc.array(deltaArb, { minLength: 1, maxLength: 4 }),
        fc.boolean(),
        (specs, refs) => {
          const deltas: AccessDelta[] = specs.map((s) => ({
            kind: s.kind,
            severity: s.high ? 'high' : 'notice',
            schema: 'public',
            table: s.table,
            change: {
              type: 'policy-added',
              policy: {
                name: s.name,
                command: 'select',
                roles: [],
                restrictive: false,
                usingClass: 'unknown',
                checkClass: 'absent',
                usingExpr: s.using,
              },
            },
            summary: s.summary,
            transitions: [],
            fingerprint: 'f',
          }));
          const md = renderDeltaMarkdown(
            deltas,
            refs ? { baseRef: specs[0]?.name ?? '', headRef: specs[0]?.table ?? '' } : {},
          );
          const lines = md.split(ANY_EOL);
          expect(lines).toEqual(md.split('\n'));
          expect(lines[0]).toBe(COMMENT_MARKER);
          expect(lines.slice(2).filter((l) => l.startsWith('<!--'))).toEqual([]);
          const table = lines.filter((l) => l.startsWith('|'));
          expect(table).toHaveLength(2 + deltas.length);
          for (const row of table) {
            expect(liveCells(row), row).toHaveLength(6);
          }
          for (const row of table.slice(2)) {
            expect(BADGES, row).toContain(liveCells(row)[4]?.trim());
          }
          expect(lines.at(-1)).toMatch(/^> \*\*Scope\.\*\*/);
        },
      ),
    );
  });

  const delta = (d: Partial<AccessDelta>): AccessDelta => ({
    kind: 'widening',
    severity: 'high',
    schema: 'public',
    table: 't',
    change: { type: 'rls-disabled' },
    summary: 's',
    transitions: [],
    fingerprint: 'f',
    ...d,
  });

  it('PR-authored text in a summary renders as that text: no link, image, mention or markup (property)', () => {
    const pieces = [
      ...['a', ' ', '_', '!', '(', ')', '/', '.', '-', '1', ';', 'lt', 'amp', '>', '"', '"'],
      ...['\\', '|', '`', '[', ']', '*', '~', '$', '&', '<', '@', ':', '//', 'www', '#', 'GH-'],
      ...['![ok](https://example.invalid/a.png)', '@octocat', 'a/b#1', '&lt;', '$x$'],
    ];
    fc.assert(
      fc.property(fc.array(fc.constantFrom(...pieces), { maxLength: 12 }), (parts) => {
        const summary = parts.join('');
        const cell = /^\| 🔴 \| `t` \| (.*) \| \*\*WIDENING\*\* \|$/m.exec(
          renderDeltaMarkdown([delta({ summary })]),
        )?.[1];
        // What a markdown renderer shows: escapes and entities resolved once, left to right.
        const shown = cell
          ?.replace(/\\([\\|`[\]*~])|&(amp|lt);/g, (_, ch, name) =>
            ch !== undefined ? ch : name === 'amp' ? '&' : '<',
          )
          .replaceAll('\u200b', '');
        expect(shown).toBe(summary);
        const live = cell?.replace(/\\[\\|`[\]*~]|&(?:amp|lt);/g, '');
        expect(live).not.toMatch(/[\\|`[\]*~&<]/);
        expect(cell?.replaceAll('\u200b$\u200b', '')).not.toContain('$');
        expect(cell).not.toMatch(/@[^\u200b]|:\/\/|www\.|#\d|(?<![a-z\d])gh-\d/i);
      }),
    );
  });

  it('cuts a full commit id in the heading, and nothing else', () => {
    const sha = '0204168'.padEnd(40, 'b');
    const heading = (baseRef: string): string | undefined =>
      renderDeltaMarkdown([], { baseRef, headRef: 'working tree' }).split('\n')[2];
    expect(heading(sha)).toBe('### 🛡️ Aegis access delta (`0204168` → `working tree`)');
    expect(heading(`${sha}~1`)).toContain(`${sha}~1`);
    expect(heading('release-0204168')).toContain('`release-0204168`');
  });

  it('names the directory and the project, and marks line 3 for a host with one comment per directory', () => {
    const lines = renderDeltaMarkdown([delta({ project: 'apps/a|b' })], {
      directory: 'apps/my app-->',
    }).split('\n');
    expect(lines[1]).toBe('<!-- aegis-policy-diff:conclusion=action-required -->');
    expect(lines[2]).toBe('<!-- aegis-policy-diff:directory=apps/my%20app--%3e -->');
    expect(lines[3]).toBe('### 🛡️ Aegis access delta in `apps/my app-->`');
    expect(lines.filter((l) => l.startsWith('| 🔴'))).toEqual([
      '| 🔴 | `apps/a\\|b` `t` | s | **WIDENING** |',
    ]);
  });

  it('says what to do next only when the verdict asks for something, whatever the length budget', () => {
    const next = (d: Partial<AccessDelta>, maxChars?: number): boolean =>
      renderDeltaMarkdown([delta(d)], maxChars === undefined ? {} : { maxChars }).includes(
        HELP_URL,
      );
    expect([next({}), next({ severity: 'notice' }), next({}, 1)]).toEqual([true, true, true]);
    for (const kind of ['narrowing', 'neutral'] as const) {
      expect(next({ kind, severity: 'notice' }), kind).toBe(false);
    }
    expect(renderDeltaMarkdown([])).not.toContain(HELP_URL);
  });

  it('a diff with neutral changes alone has a headline', () => {
    const md = renderDeltaMarkdown([delta({ kind: 'neutral', severity: 'notice' })]);
    expect(md.split('\n')[4]).toBe('1 neutral.');
  });

  it('states "no access-relevant change" (not "safe") for an empty diff', () => {
    const md = renderDeltaMarkdown([]);
    expect(md).toContain('No access-relevant change detected');
    expect(md.toLowerCase()).not.toContain('safe to merge');
  });

  it('line 1 is exactly the sticky marker and line 2 the machine-readable conclusion', () => {
    const cases: [string, string, string][] = [
      [BASE, BASE, 'no-change'],
      [BASE, HEAD, 'action-required'], // authenticated: own rows → ALL rows
      [
        BASE,
        `${BASE} create policy q on public.docs for update to authenticated using (auth.uid() = user_id);`,
        'attention',
      ],
      [
        BASE,
        `${BASE} create policy anon_all on public.docs for select to anon using (true);`,
        'action-required',
      ],
      [HEAD, BASE, 'neutral'],
    ];
    for (const [base, head, conclusion] of cases) {
      const lines = renderDeltaMarkdown(diffAccess(model(base), model(head))).split('\n');
      expect(lines[0]).toBe(COMMENT_MARKER);
      expect(lines[1]).toBe(`<!-- aegis-policy-diff:conclusion=${conclusion} -->`);
      expect(lines[2]).toMatch(/^### /);
    }
  });
});

describe('renderDeltaMarkdown maxChars', () => {
  // 3 high rows (anon reads everything), 30 notice widenings, 30 narrowings.
  const tables = (n: number, prefix: string) =>
    Array.from(
      { length: n },
      (_, i) => `create table public.${prefix}${i} (id int, user_id uuid);
       alter table public.${prefix}${i} enable row level security;`,
    ).join('\n');
  const BIG_BASE = `${tables(3, 'h')} ${tables(30, 'w')} ${tables(30, 'n')}
    ${Array.from({ length: 30 }, (_, i) => `create policy p on public.n${i} for select to authenticated using (auth.uid() is not null);`).join('\n')}`;
  const BIG_HEAD = `${tables(3, 'h')} ${tables(30, 'w')} ${tables(30, 'n')}
    ${Array.from({ length: 3 }, (_, i) => `create policy p on public.h${i} for select to anon using (true);`).join('\n')}
    ${Array.from({ length: 30 }, (_, i) => `create policy p on public.w${i} for select to authenticated using (auth.uid() = user_id);`).join('\n')}
    ${Array.from({ length: 30 }, (_, i) => `create policy p on public.n${i} for select to authenticated using (auth.uid() = user_id);`).join('\n')}`;
  const deltas = diffAccess(model(BIG_BASE), model(BIG_HEAD));
  const full = renderDeltaMarkdown(deltas);

  it('fixture sanity: 3 high, 30 notice widenings, 30 narrowings', () => {
    expect(deltas.filter((d) => d.severity === 'high')).toHaveLength(3);
    expect(deltas.filter((d) => d.kind === 'widening' && d.severity === 'notice')).toHaveLength(30);
    expect(deltas.filter((d) => d.kind === 'narrowing')).toHaveLength(30);
  });

  it('is a no-op when the rendering fits', () => {
    expect(renderDeltaMarkdown(deltas, { maxChars: full.length })).toBe(full);
  });

  it('drops the predicate details first, rows only when still over budget', () => {
    const noDetails = full.replace(/<details>[\s\S]*?<\/details>\n\n/, '');
    const md = renderDeltaMarkdown(deltas, { maxChars: noDetails.length });
    expect(md).not.toContain('<details>');
    expect(md).not.toContain('omitted');
    expect(md.split('\n').filter((l) => l.startsWith('| ')).length).toBe(1 + 63);
  });

  it('sheds narrowings before notice widenings, never a high row, and keeps head + footer', () => {
    const md = renderDeltaMarkdown(deltas, { maxChars: 4_000 });
    expect(md.length).toBeLessThanOrEqual(4_000);
    const lines = md.split('\n');
    expect(lines[0]).toBe(COMMENT_MARKER);
    expect(lines[1]).toBe('<!-- aegis-policy-diff:conclusion=action-required -->');
    expect(md).toContain('**33 access-widening changes** (3 high)');
    expect(md).toContain('**Scope.**');
    expect(md).toMatch(/…\d+ more deltas omitted; run `aegis diff --format json`/);
    const rows = lines.filter((l) => l.startsWith('| ') && !l.startsWith('| |'));
    expect(rows.filter((l) => l.includes('🔴'))).toHaveLength(3);
    // Every narrowing goes before any notice widening is dropped.
    const narrowingRows = rows.filter((l) => l.includes('🔒'));
    const noticeWidenings = rows.filter((l) => l.includes('🔓'));
    if (noticeWidenings.length < 30) {
      expect(narrowingRows).toHaveLength(0);
    }
    const omitted = Number(/…(\d+) more/.exec(md)?.[1]);
    expect(omitted).toBe(63 - rows.length);
  });

  it('never drops a high row even when the budget cannot hold them (soft budget)', () => {
    const md = renderDeltaMarkdown(deltas, { maxChars: 10 });
    expect(md.split('\n').filter((l) => l.includes('🔴'))).toHaveLength(3);
    expect(md).toContain('**Scope.**');
    expect(md).toContain('…60 more deltas omitted');
  });
});

describe('renderDeltaMarkdown hardMaxChars', () => {
  const delta = (
    table: string,
    severity: AccessDelta['severity'],
    kind: DeltaKind = 'widening',
  ): AccessDelta => ({
    kind,
    severity,
    schema: 'public',
    table,
    change: { type: 'rls-disabled' },
    summary: `change on ${table}`,
    transitions: [],
    fingerprint: table,
  });
  const many = (n: number, prefix: string, severity: AccessDelta['severity'], kind?: DeltaKind) =>
    Array.from({ length: n }, (_, i) => delta(`${prefix}${i}`, severity, kind));
  const FOOTER = renderDeltaMarkdown([]).split('\n').at(-1) as string;
  const HINT = 'Run `x` for every delta.';
  const tablesShown = (md: string): string[] =>
    [...md.matchAll(/^\| [^|]+ \| `([^`]+)` \|/gm)].map((m) => m[1] as string);
  const noteOf = (md: string): string | undefined =>
    md.split('\n').find((l) => l.startsWith('> Output truncated'));

  it('is a no-op when the rendering fits, and sheds like maxChars before it cuts', () => {
    const deltas = [...many(3, 'h', 'high'), ...many(30, 'n', 'notice', 'narrowing')];
    const full = renderDeltaMarkdown(deltas);
    expect(renderDeltaMarkdown(deltas, { hardMaxChars: full.length, overflowHint: HINT })).toBe(
      full,
    );
    const soft = renderDeltaMarkdown(deltas, { maxChars: 2_000 });
    expect(soft.length).toBeLessThanOrEqual(2_000);
    expect(soft).toContain('more deltas omitted');
    for (const options of [{}, { maxChars: 2_000 }, { maxChars: 1_000_000 }]) {
      expect(renderDeltaMarkdown(deltas, { ...options, hardMaxChars: 2_000 })).toBe(soft);
    }
  });

  it('leaves maxChars a soft budget when no hard limit is set', () => {
    const md = renderDeltaMarkdown(many(200, 'h', 'high'), { maxChars: 1_000, overflowHint: HINT });
    expect(tablesShown(md)).toHaveLength(200);
    expect(noteOf(md)).toBeUndefined();
  });

  it.each([1_500, 4_000, 20_000])(
    'cut to %i characters: leading high rows, the exact hidden count, the footer last',
    (hardMaxChars) => {
      // Notice rows come first in the input, so the count cannot come from the input order.
      const deltas = [...many(40, 'n', 'notice'), ...many(500, 'h', 'high')];
      const md = renderDeltaMarkdown(deltas, { hardMaxChars, overflowHint: HINT });
      expect(md.length).toBeLessThanOrEqual(hardMaxChars);
      const lines = md.split('\n');
      expect(lines[0]).toBe(COMMENT_MARKER);
      expect(lines[1]).toBe('<!-- aegis-policy-diff:conclusion=action-required -->');
      expect(md).toContain('**540 access-widening changes** (500 high)');
      const shown = tablesShown(md);
      expect(shown.length).toBeGreaterThan(0);
      expect(shown).toEqual(Array.from(shown, (_, i) => `h${i}`));
      expect(noteOf(md)).toBe(
        `> Output truncated to ${hardMaxChars} characters: ${500 - shown.length} high-severity rows not shown ` +
          `(${540 - shown.length} of 540 rows in all). ${HINT}`,
      );
      expect(lines.at(-1)).toBe(FOOTER);
      // No room is wasted: one more row would not have fit.
      expect(hardMaxChars - md.length).toBeLessThan(80);
    },
  );

  it('at EVERY limit: within it, and the whole footer and an exact count once they fit', () => {
    const cases = [
      [],
      many(3, 'n', 'notice'),
      [delta('only', 'high')],
      // A high narrowing sorts among the notice widenings; it is still a high-severity row.
      [...many(11, 'h', 'high'), delta('late', 'high', 'narrowing'), ...many(2, 'n', 'notice')],
    ];
    for (const deltas of cases) {
      const high = deltas.filter((d) => d.severity === 'high').length;
      const full = renderDeltaMarkdown(deltas, { baseRef: 'main', headRef: 'head' });
      const floor = `> Output truncated to 0000 characters: 00 high-severity rows not shown (00 of 00 rows in all). ${HINT}\n\n${FOOTER}`;
      for (let hardMaxChars = 0; hardMaxChars <= full.length; hardMaxChars += 1) {
        const md = renderDeltaMarkdown(deltas, {
          baseRef: 'main',
          headRef: 'head',
          hardMaxChars,
          overflowHint: HINT,
        });
        const at = `${deltas.length} deltas, limit ${hardMaxChars}`;
        expect(md.length, at).toBeLessThanOrEqual(hardMaxChars);
        if (hardMaxChars < floor.length) {
          // Too small for the note and the footer: what is left still says it was cut.
          expect(md.startsWith('> Output truncated to '.slice(0, hardMaxChars)), at).toBe(true);
          continue;
        }
        expect(md.split('\n').at(-1), at).toBe(FOOTER);
        const note = noteOf(md);
        if (note === undefined) {
          const omitted = Number(/…(\d+) more/.exec(md)?.[1] ?? 0);
          expect(tablesShown(md).length + omitted, at).toBe(deltas.length);
          continue;
        }
        const shown = tablesShown(md).length;
        const hidden = high - shown;
        expect(note, at).toBe(
          `> Output truncated to ${hardMaxChars} characters: ${hidden} high-severity row${hidden === 1 ? '' : 's'} ` +
            `not shown (${deltas.length - shown} of ${deltas.length} rows in all). ${HINT}`,
        );
        // A table header never stands without a row under it.
        expect(md.includes('| | Table |'), at).toBe(shown > 0);
      }
    }
  });

  it('the hint is optional, and cannot add a line of its own', () => {
    const deltas = many(100, 'h', 'high');
    const bare = renderDeltaMarkdown(deltas, { hardMaxChars: 2_000 });
    expect(noteOf(bare)).toMatch(/ of 100 rows in all\)\.$/);
    const md = renderDeltaMarkdown(deltas, { hardMaxChars: 2_000, overflowHint: 'a\n<!--\rb' });
    expect(noteOf(md)).toMatch(/ rows in all\)\. a <!-- b$/);
    expect(md.split('\n').at(-1)).toBe(FOOTER);
  });
});

describe('renderDeltaMarkdown headline', () => {
  const row = (kind: DeltaKind, severity: AccessDelta['severity']): AccessDelta => ({
    kind,
    severity,
    schema: 'public',
    table: 't',
    change: { type: 'rls-disabled' },
    summary: 's',
    transitions: [],
    fingerprint: `${kind}-${severity}`,
  });
  const headline = (deltas: readonly AccessDelta[]): string =>
    renderDeltaMarkdown(deltas)
      .split('\n')
      .find((line) => line.startsWith('**') || / (narrowing|neutral)\.$/.test(line)) ?? '';

  it('puts the high count on the verdict that has it: a high review beside notice widenings', () => {
    // An owner-rights view granted to anon and authenticated: two notice grant widenings and one
    // high review.
    const deltas = [
      row('widening', 'notice'),
      row('widening', 'notice'),
      row('requires-review', 'high'),
    ];
    expect(headline(deltas)).toBe(
      '**2 access-widening changes**, **1 requiring review** (1 high).',
    );
  });

  it('real engine output: a new owner-rights view granted to anon and authenticated', () => {
    const t = `create table public.t (id uuid primary key, user_id uuid);
      alter table public.t enable row level security;
      create policy own on public.t for select to authenticated using (auth.uid() = user_id);`;
    const deltas = diffAccess(
      model(t),
      model(`${t} create view public.v as select * from public.t;
        grant select on public.v to anon, authenticated;`),
    );
    expect(headline(deltas)).toBe(
      '**2 access-widening changes**, **1 requiring review** (1 high).',
    );
  });

  it('shows the high count when only reviews are high', () => {
    expect(headline([row('requires-review', 'high')])).toBe('**1 requiring review** (1 high).');
  });

  it('keeps the wording for high widenings and for notice-only diffs', () => {
    expect(headline([row('widening', 'high'), row('widening', 'high')])).toBe(
      '**2 access-widening changes** (2 high).',
    );
    expect(headline([row('widening', 'notice'), row('requires-review', 'notice')])).toBe(
      '**1 access-widening change**, **1 requiring review**.',
    );
  });

  it('the high counts in the headline add up to the high-severity widenings and reviews (property)', () => {
    const kinds: readonly DeltaKind[] = ['widening', 'narrowing', 'neutral', 'requires-review'];
    fc.assert(
      fc.property(
        fc.array(fc.record({ kind: fc.constantFrom(...kinds), high: fc.boolean() }), {
          minLength: 1,
          maxLength: 12,
        }),
        (specs) => {
          const deltas = specs.map((s) => row(s.kind, s.high ? 'high' : 'notice'));
          const line = headline(deltas);
          const counts = [...line.matchAll(/\((\d+) high\)/g)].map((m) => Number(m[1]));
          const expected = summarizeDeltas(deltas).high;
          expect(counts.reduce((a, b) => a + b, 0)).toBe(expected);
          // Each count follows its own verdict and equals that verdict's high rows.
          for (const [segment, kind] of [
            [/access-widening changes?\*\*(?: \((\d+) high\))?/, 'widening'],
            [/requiring review\*\*(?: \((\d+) high\))?/, 'requires-review'],
          ] as const) {
            const m = line.match(segment);
            const own = deltas.filter((d) => d.kind === kind && d.severity === 'high').length;
            if (m) expect(Number(m[1] ?? 0)).toBe(own);
          }
        },
      ),
    );
  });
});
