import { describe, expect, it } from 'vitest';
import { sqlSourceOf } from './sql-source';

describe('sqlSourceOf', () => {
  it('keeps the display path alone without a repository root', () => {
    expect(sqlSourceOf('/r/supabase/migrations/1.sql', 'x', undefined)).toEqual({
      path: '/r/supabase/migrations/1.sql',
      text: 'x',
    });
  });

  it('adds the /-separated path from the root as replayPath', () => {
    expect(sqlSourceOf('/r/supabase/migrations/1.sql', 'x', '/r').replayPath).toBe(
      'supabase/migrations/1.sql',
    );
  });

  it('places a file outside the root (or the root itself) by its own path', () => {
    for (const path of ['/elsewhere/supabase/migrations/1.sql', '/r', '/']) {
      expect([path, sqlSourceOf(path, 'x', '/r').replayPath]).toEqual([path, undefined]);
    }
  });

  it('does not mistake a name starting with two dots for a parent directory', () => {
    expect(sqlSourceOf('/r/..migrations/1.sql', 'x', '/r').replayPath).toBe('..migrations/1.sql');
  });
});
