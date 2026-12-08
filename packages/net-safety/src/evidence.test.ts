import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { captureResponse, redactHeaderValue, redactKnownSecrets, redactSecrets } from './evidence';

describe('redactSecrets', () => {
  it('masks a JWT', () => {
    const jwt = 'eyJhbGciOiJIUzI1Niated.eyJzdWIiOiIxMjM0NTY.SflKxwRJSMeKKF2QT4fwpM';
    expect(redactSecrets(`token=${jwt}`)).not.toContain(jwt);
    expect(redactSecrets(`token=${jwt}`)).toContain('[REDACTED]');
  });

  it('masks a long hex secret', () => {
    expect(redactSecrets('sig=0123456789abcdef0123456789abcdef0123456789')).toContain('[REDACTED]');
  });

  it('leaves benign text untouched', () => {
    expect(redactSecrets('hello world 42')).toBe('hello world 42');
  });

  // Provider-format fixtures are assembled from pieces with short fake bodies: a literal in source would
  // trip GitHub push protection. Each body is long enough for its pattern's minimum and nothing more.
  const FAKE = 'FAKEnotReal9abcdEF';
  const providerSecrets: ReadonlyArray<readonly [string, string]> = [
    ['a Supabase secret API key', ['sb', 'secret', FAKE].join('_')],
    ['a GitHub fine-grained PAT', ['github', 'pat', `11${FAKE}GH`].join('_')],
    ['an @supabase/ssr session cookie value', `base64-eyJ${FAKE}`],
    ['an OpenAI project key', ['sk', 'proj', FAKE].join('-')],
    ['an OpenAI service-account key', ['sk', 'svcacct', FAKE].join('-')],
    ['an OpenAI admin key', ['sk', 'admin', FAKE].join('-')],
    ['a legacy OpenAI key', ['sk', `${FAKE}${FAKE}`].join('-')],
    ['an Anthropic API key', ['sk', 'ant', 'api03', FAKE].join('-')],
  ];
  for (const [label, secret] of providerSecrets) {
    it(`masks ${label} in a response body`, () => {
      const out = redactSecrets(`{"config":"${secret}","ok":true}`);
      expect(out).not.toContain(secret);
      expect(out).toBe('{"config":"[REDACTED]","ok":true}');
    });
  }

  it('masks every chunk of a chunked Supabase auth cookie, including continuations with no prefix', () => {
    // @supabase/ssr splits a large session across `.0`, `.1`, …; only `.0` starts with `base64-eyJ`, so
    // the later chunks are recognisable only by the cookie name.
    const ref = 'abcdefghijklmnopqrst';
    const text = `sb-${ref}-auth-token.0=base64-eyJ${FAKE}; sb-${ref}-auth-token.1=${FAKE}Tail; theme=dark`;
    const out = redactSecrets(text);
    expect(out).not.toContain(FAKE);
    expect(out).toBe(
      `sb-${ref}-auth-token.0=[REDACTED]; sb-${ref}-auth-token.1=[REDACTED]; theme=dark`,
    );
  });

  it('leaves look-alike prefixes that carry no secret body untouched', () => {
    const text =
      'see sb_secret_ short, sk-proj- docs, base64-eyJ, sk-fading-circle-inner-element-number-one and task-0123456789abcdefghijklmnopqrstuvwxyz';
    expect(redactSecrets(text)).toBe(text);
  });

  it('masks credential-named query parameters by name, since opaque tokens have no shape', () => {
    expect(redactSecrets('/dash?access_token=opaque123&page=2')).toBe(
      '/dash?access_token=[REDACTED]&page=2',
    );
    expect(redactSecrets('/storage/v1/object/sign/b/f.png?token=abc')).toBe(
      '/storage/v1/object/sign/b/f.png?token=[REDACTED]',
    );
    expect(
      redactSecrets('/f?X-Amz-Credential=c1&X-Amz-Signature=s1&X-Amz-Security-Token=t1&v=1'),
    ).toBe(
      '/f?X-Amz-Credential=[REDACTED]&X-Amz-Signature=[REDACTED]&X-Amz-Security-Token=[REDACTED]&v=1',
    );
    expect(redactSecrets('/cb?code=xyz&state=s1')).toBe('/cb?code=[REDACTED]&state=s1');
    expect(redactSecrets('/blob?sv=1&sig=abc')).toBe('/blob?sv=1&sig=[REDACTED]');
    expect(redactSecrets('/api?apiKey=k1')).toBe('/api?apiKey=[REDACTED]');
  });

  it('masks a credential-named field of a form-encoded body, including the leading one', () => {
    expect(redactSecrets('password=hunter2&user=alice')).toBe('password=[REDACTED]&user=alice');
    expect(redactSecrets('user=alice&client_secret=s3cr3t')).toBe(
      'user=alice&client_secret=[REDACTED]',
    );
  });

  it('masks tokens in a URL fragment (the Supabase implicit-flow redirect)', () => {
    expect(redactSecrets('/cb#access_token=abc&refresh_token=def&type=magiclink')).toBe(
      '/cb#access_token=[REDACTED]&refresh_token=[REDACTED]&type=magiclink',
    );
  });

  it('masks a credential-named cookie in an echoed cookie string', () => {
    expect(redactSecrets('echo: theme=dark; sessionid=s1; connect.sid=s2;csrftoken=c1')).toBe(
      'echo: theme=dark; sessionid=[REDACTED]; connect.sid=[REDACTED];csrftoken=[REDACTED]',
    );
  });

  it('masks any *_key / *-key parameter', () => {
    expect(redactSecrets('/s?access_key=a1&x-api-key=a2&private_key=a3&keyboard=k')).toBe(
      '/s?access_key=[REDACTED]&x-api-key=[REDACTED]&private_key=[REDACTED]&keyboard=k',
    );
  });

  it('masks a credential parameter nested inside another parameter value', () => {
    expect(redactSecrets('/login?next=/cb?token=abc')).toBe('/login?next=/cb?token=[REDACTED]');
  });

  it('masks a percent-encoded credential parameter name', () => {
    expect(redactSecrets('/x?%74oken=abc&p=1')).toBe('/x?%74oken=[REDACTED]&p=1');
  });

  it('keeps the query parameters the probes inject (their evidence must stay readable)', () => {
    const text = '/r?next=https://evil.example/x&q=aeg1a2b3c4d&id=1&url=http://c/x&redirect=/home';
    expect(redactSecrets(text)).toBe(text);
  });

  it('stops a masked value at a quote, so the rest of a JSON body survives', () => {
    expect(redactSecrets('{"next":"/cb?code=abc","user":"alice"}')).toBe(
      '{"next":"/cb?code=[REDACTED]","user":"alice"}',
    );
  });

  // Redaction runs on hostile response bodies. Measured as the RATIO of two sizes, interleaved and best of
  // three, so a slow or loaded machine slows both sides alike: a linear pass costs ~8x for 8x the input.
  it('costs time linear in the input, even on inputs built to make the patterns backtrack', () => {
    const adversarial = (n: number): string =>
      `${'?a'.repeat(n)}${'sb-'.repeat(n)}${'&tok'.repeat(n)}?${'a'.repeat(n)};${' '.repeat(n)}${'; '.repeat(n)}${'sk-'.repeat(n)}${'sk-proj-'.repeat(n)}base64-eyJ${'A'.repeat(n)}!${'x'.repeat(n)}`;
    const elapsed = (text: string): number => {
      const started = performance.now();
      redactSecrets(text);
      return performance.now() - started;
    };
    const small = adversarial(5_000);
    const large = adversarial(40_000);
    elapsed(small); // warm-up: JIT and regex caches
    let fastestSmall = Number.POSITIVE_INFINITY;
    let fastestLarge = Number.POSITIVE_INFINITY;
    for (let run = 0; run < 3; run += 1) {
      fastestSmall = Math.min(fastestSmall, elapsed(small));
      fastestLarge = Math.min(fastestLarge, elapsed(large));
    }
    expect(fastestLarge / fastestSmall).toBeLessThan(20);
  }, 60_000);

  it('property: a generated JWT never survives redaction', () => {
    const segment = fc.stringMatching(/^[A-Za-z0-9_-]{10,20}$/);
    fc.assert(
      fc.property(segment, segment, segment, (a, b, c) => {
        const jwt = `eyJ${a}.${b}.${c}`;
        expect(redactSecrets(`auth ${jwt} end`)).not.toContain(jwt);
      }),
      { numRuns: 50 },
    );
  });
});

describe('redactKnownSecrets', () => {
  it('masks every literal occurrence of a known secret, whatever its shape', () => {
    expect(redactKnownSecrets('a opaqueValue9 b opaqueValue9', ['opaqueValue9'])).toBe(
      'a [REDACTED] b [REDACTED]',
    );
  });

  it('treats a secret as a literal, never as a pattern', () => {
    expect(redactKnownSecrets('x a.b+c(d)* y axbbc', ['a.b+c(d)*'])).toBe('x [REDACTED] y axbbc');
  });

  it('masks a longer secret whole even when it contains a shorter one', () => {
    expect(redactKnownSecrets('sid=longSecret99', ['longSecret99', 'sid=longSecret99'])).toBe(
      '[REDACTED]',
    );
  });

  it('ignores values too short to identify a secret, which would corrupt unrelated text', () => {
    expect(redactKnownSecrets('dark mode, dark theme', ['dark', ''])).toBe('dark mode, dark theme');
  });
});

describe('redactHeaderValue', () => {
  it('fully masks sensitive headers', () => {
    expect(redactHeaderValue('set-cookie', 'sid=secretvalue')).toBe('[REDACTED]');
    expect(redactHeaderValue('authorization', 'Bearer abc')).toBe('[REDACTED]');
  });

  it('passes through a non-sensitive header', () => {
    expect(redactHeaderValue('content-type', 'text/html')).toBe('text/html');
  });

  it('fully masks anti-CSRF tokens, case-insensitively', () => {
    expect(redactHeaderValue('X-CSRF-Token', 'abc')).toBe('[REDACTED]');
    expect(redactHeaderValue('x-xsrf-token', 'abc')).toBe('[REDACTED]');
  });

  it('masks a credential-named query parameter inside a non-sensitive header such as Location', () => {
    expect(redactHeaderValue('location', '/cb?code=abc&state=s1')).toBe(
      '/cb?code=[REDACTED]&state=s1',
    );
  });
});

describe('captureResponse — the body is bounded (never buffers an oversized response)', () => {
  it('truncates a body larger than the cap and flags it', async () => {
    const captured = await captureResponse(new Response('x'.repeat(10_000)), 5, 100);
    expect(captured.truncated).toBe(true);
    expect(captured.body.length).toBe(100);
  });

  it('returns a small body whole and not truncated', async () => {
    const captured = await captureResponse(new Response('ok'), 1, 100);
    expect(captured.truncated).toBe(false);
    expect(captured.body).toBe('ok');
  });
});
