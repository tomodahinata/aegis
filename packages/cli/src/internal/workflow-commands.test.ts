import { describe, expect, it } from 'vitest';
import { escapeData, escapeProperty, formatAnnotation } from './workflow-commands';

describe('workflow-command encoding', () => {
  it('escapes data per the runner rules (%, CR, LF)', () => {
    expect(escapeData('100% a\r\nb')).toBe('100%25 a%0D%0Ab');
  });

  it('additionally escapes : and , in property values', () => {
    expect(escapeProperty('a,b:c%\n')).toBe('a%2Cb%3Ac%25%0A');
  });

  it('cannot be broken into a second command by PR-authored text', () => {
    const evil = 'Table "x\n::stop-commands::pwn\n::error file=a::fake"';
    const line = formatAnnotation({
      level: 'error',
      file: 'f,ile:x',
      line: 1,
      col: 2,
      message: evil,
    });
    expect(line.split('\n')).toHaveLength(1);
    expect(line).toBe(
      '::error file=f%2Cile%3Ax,line=1,col=2::Table "x%0A::stop-commands::pwn%0A::error file=a::fake"',
    );
  });

  // Every character the runner treats specially, alone and in combination (no fast-check in this package).
  const NASTY = [
    '',
    '%',
    '%0A',
    ':',
    '::',
    ',',
    '\r',
    '\n',
    '\r\n',
    '::error::x',
    'a,b:c\n::d',
    '%25%0D',
  ];

  it.each(NASTY.flatMap((file) => NASTY.map((message) => [file, message] as const)))(
    'yields one line whose properties parse back unambiguously (file=%j, message=%j)',
    (file, message) => {
      const line = formatAnnotation({ level: 'warning', file, line: 3, col: 4, message });
      expect(line).not.toMatch(/[\r\n]/);
      const props = line.slice('::warning '.length, line.indexOf('::', 2));
      const parts = props.split(',');
      expect(parts).toHaveLength(3);
      expect(parts[0]?.slice('file='.length)).not.toContain(':');
    },
  );
});
