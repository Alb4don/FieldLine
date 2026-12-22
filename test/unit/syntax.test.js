import assert from 'node:assert/strict';
import { test } from 'node:test';
import { splitQuoted, unquote } from '../../public/js/core/chars.js';
import { parseSetCookie } from '../../public/js/syntax/cookie.js';
import { isBroad, parsePolicies } from '../../public/js/syntax/csp.js';
import { parseMediaType } from '../../public/js/syntax/media-type.js';
import { parseOrigin } from '../../public/js/syntax/origin.js';
import { parseDictionary, parseTokenItem } from '../../public/js/syntax/structured.js';

test('quoted separators do not split and escapes are honoured', () => {
  assert.deepEqual(splitQuoted('a="x,y", b="\\",", c', ','), ['a="x,y"', 'b="\\","', 'c']);
  assert.equal(unquote('"a\\"b"'), 'a"b');
});

test('CSP tokenizer keeps the first of duplicate directives and splits policies on commas', () => {
  const [first, second] = parsePolicies("Script-Src 'self' ; ;script-src *;, img-src *");
  assert.deepEqual(first, { directives: [{ name: 'script-src', values: ["'self'"] }], duplicates: ['script-src'] });
  assert.equal(second.directives[0].name, 'img-src');
  assert.deepEqual(parsePolicies(' ; , ;'), []);
});

test('CSP wildcard detection separates whole-web sources from subdomain wildcards', () => {
  for (const source of ['*', 'https:', 'http:', 'https://*', '*:443', 'https://*:8443']) {
    assert.equal(isBroad(source), true, source);
  }
  for (const source of ['*.a.example', 'https://a.example', "'self'", 'https://a.example:*']) {
    assert.equal(isBroad(source), false, source);
  }
});

test('cookie tokenizer reads names, flags and the last duplicate attribute', () => {
  const cookie = parseSetCookie('a=b=c; SECURE; Path=/x; path=/ ;; SameSite = Lax');
  assert.equal(cookie.name, 'a');
  assert.equal(cookie.valueLength, 3);
  assert.deepEqual([...cookie.attributes], [['secure', ''], ['path', '/'], ['samesite', 'Lax']]);
  assert.equal(parseSetCookie('novalue; Secure').wellFormed, false);
  assert.equal(parseSetCookie('=v').wellFormed, false);
});

test('media type parser reads charset and rejects malformed types', () => {
  assert.deepEqual(parseMediaType('Text/HTML; charset="UTF-8"'), { essence: 'text/html', charset: 'utf-8' });
  for (const value of ['', 'html', 'text/', '/html', 'text/html, text/plain', 'text html/x']) {
    assert.equal(parseMediaType(value), null, value);
  }
});

test('structured item parser is case-sensitive and strict', () => {
  assert.equal(parseTokenItem('same-origin; report-to="x"'), 'same-origin');
  assert.equal(parseTokenItem('same-origin;a;b=1.5'), 'same-origin');
  for (const value of ['', '"same-origin"', 'same-origin, same-origin', 'same-origin;', 'a b', '1']) {
    assert.equal(parseTokenItem(value), null, value);
  }
});

test('structured dictionary parser accepts Permissions-Policy and rejects Feature-Policy syntax', () => {
  const members = parseDictionary('camera=(), geolocation=(self "https://a.example");report-to=x, usb=*, midi');
  assert.deepEqual([...members.keys()], ['camera', 'geolocation', 'usb', 'midi']);
  assert.equal(members.get('geolocation').value.length, 2);
  for (const value of ["camera 'none'", 'camera=(', 'camera=(),', 'Camera=()', 'camera=("a""b")', 'camera="a', 'camera=()x']) {
    assert.equal(parseDictionary(value), null, value);
  }
});

test('origin parser accepts serialized origins only', () => {
  assert.deepEqual(parseOrigin('https://a.example:8443'), { scheme: 'https' });
  assert.deepEqual(parseOrigin('http://[::1]:80'), { scheme: 'http' });
  for (const value of ['a.example', 'https://', 'https://a/', 'https://a/x', 'https://a, https://b', '://a', 'https://a:x', 'https://a:']) {
    assert.equal(parseOrigin(value), null, value);
  }
});
