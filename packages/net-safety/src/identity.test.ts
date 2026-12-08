import { describe, expect, it } from 'vitest';
import { authHeaders, credentialValues, type Identity } from './identity';

// Short, obviously fake credential values: provider-shaped literals trip GitHub push protection.
const as = (auth: Identity['auth']): Identity => ({ label: 'a', auth });

describe('authHeaders — the one mapping from an identity to the headers that assert it', () => {
  it('sends a cookie identity as the Cookie header', () => {
    expect(authHeaders(as({ kind: 'cookie', cookie: 'sid=1' }))).toEqual({ cookie: 'sid=1' });
  });

  it('sends a bearer identity as an Authorization: Bearer header', () => {
    expect(authHeaders(as({ kind: 'bearer', token: 't' }))).toEqual({ authorization: 'Bearer t' });
  });

  it('sends a header identity under its own header name', () => {
    expect(authHeaders(as({ kind: 'header', name: 'x-api-key', value: 'v' }))).toEqual({
      'x-api-key': 'v',
    });
  });

  it('asserts exactly one credential per identity, never a second kind alongside it', () => {
    const kinds: Identity['auth'][] = [
      { kind: 'cookie', cookie: 'sid=1' },
      { kind: 'bearer', token: 't' },
      { kind: 'header', name: 'x-api-key', value: 'v' },
    ];
    for (const auth of kinds) {
      expect(Object.keys(authHeaders(as(auth)))).toHaveLength(1);
    }
  });
});

describe('credentialValues — what to mask by value if a response echoes the credential back', () => {
  it('yields the whole cookie string and each cookie value, since an echo may carry either', () => {
    expect(credentialValues(as({ kind: 'cookie', cookie: 'theme=dark; sid=s1=x; bare' }))).toEqual([
      'theme=dark; sid=s1=x; bare',
      'dark',
      's1=x',
      'bare',
    ]);
  });

  it('yields the bearer token and the header value', () => {
    expect(credentialValues(as({ kind: 'bearer', token: 't' }))).toEqual(['t']);
    expect(credentialValues(as({ kind: 'header', name: 'x-api-key', value: 'v' }))).toEqual(['v']);
  });

  it('drops empty pieces of a cookie string', () => {
    expect(credentialValues(as({ kind: 'cookie', cookie: 'a=; ;b=1' }))).toEqual(['a=; ;b=1', '1']);
  });

  it('also yields a cookie value URL-decoded, the form a server framework hands the app', () => {
    expect(credentialValues(as({ kind: 'cookie', cookie: 'sid=s%3Aab.c%2Bd; x=1' }))).toEqual([
      'sid=s%3Aab.c%2Bd; x=1',
      's%3Aab.c%2Bd',
      's:ab.c+d',
      '1',
    ]);
  });

  it('keeps a cookie value with a malformed escape as sent, and still yields the others', () => {
    expect(credentialValues(as({ kind: 'cookie', cookie: 'a=50%; b=x%3Ay' }))).toEqual([
      'a=50%; b=x%3Ay',
      '50%',
      'x%3Ay',
      'x:y',
    ]);
  });

  it('also yields the bare credential of a header value that starts with an auth scheme', () => {
    for (const scheme of ['Bearer', 'Token']) {
      expect(
        credentialValues(as({ kind: 'header', name: 'authorization', value: `${scheme} opaque9` })),
      ).toEqual([`${scheme} opaque9`, 'opaque9']);
    }
  });
});
