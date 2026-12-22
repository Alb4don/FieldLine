import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { finding, html, response, verdict } from '../support/analysis.js';

const table = (ruleId, header, cases) => describe(ruleId, () => {
  for (const [value, expected, ...extra] of cases) {
    const line = value === null ? [] : [`${header}: ${value}`];
    test(`${value === null ? 'absent' : value}${extra.length ? ` with ${extra.join(' | ')}` : ''} is ${expected}`, () => {
      assert.equal(verdict(html(...line, ...extra), ruleId), expected);
    });
  }
});

table('strict-transport-security', 'Strict-Transport-Security', [
  [null, 'fail/high'],
  ['max-age=63072000; includeSubDomains; preload', 'pass'],
  ['max-age=63072000; includeSubDomains', 'pass'],
  ['MAX-AGE="31536000" ; INCLUDESUBDOMAINS', 'pass'],
  ['max-age=86400; includeSubDomains', 'warning/medium'],
  ['max-age=63072000', 'warning/low'],
  ['max-age=63072000; preload', 'warning/low'],
  ['max-age=0', 'fail/high'],
  ['includeSubDomains', 'fail/high'],
  ['max-age=-1', 'fail/high'],
  ['max-age', 'fail/high'],
  ['max-age=1; max-age=2', 'fail/high'],
  ['max-age=63072000; includeSubDomains', 'pass', 'Strict-Transport-Security: max-age=0']
]);

const STRICT = "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const swap = (name, value) => STRICT.split('; ').filter((item) => !item.startsWith(name)).concat(value ? [`${name} ${value}`] : []).join('; ');

table('content-security-policy', 'Content-Security-Policy', [
  [null, 'fail/high'],
  ['', 'fail/high'],
  ["default-src 'self'; form-action 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests", 'pass'],
  ["script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'; default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'", 'pass'],
  [STRICT, 'pass'],
  [swap('script-src', "'self' 'unsafe-inline'"), 'fail/high'],
  [swap('script-src', "'self' 'unsafe-inline' 'sha256-abc'"), 'pass'],
  [swap('script-src', "'self' 'UNSAFE-EVAL'"), 'warning/medium'],
  [swap('script-src', '*'), 'fail/high'],
  [swap('script-src', 'https:'), 'fail/high'],
  [swap('script-src', "'self' data:"), 'fail/high'],
  [swap('script-src', 'https://*.a.example'), 'warning/low'],
  [swap('script-src', 'self'), 'warning/medium'],
  [`${STRICT}; script-src-attr 'unsafe-inline'`, 'fail/high'],
  [swap('object-src', '*'), 'warning/medium'],
  [swap('base-uri', ''), 'warning/medium'],
  [swap('form-action', ''), 'warning/medium'],
  [swap('frame-ancestors', ''), 'warning/medium'],
  [swap('frame-ancestors', ''), 'warning/low', 'X-Frame-Options: DENY'],
  [swap('frame-ancestors', 'https:'), 'warning/medium'],
  [`${STRICT}; style-src 'unsafe-inline'`, 'warning/low'],
  [`${STRICT}; img-src *`, 'warning/low'],
  [`${STRICT}; scrpt-src 'self'`, 'warning/low'],
  [`${STRICT}; script-src *`, 'warning/low'],
  ["default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'", 'warning/low'],
  ["base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'", 'fail/high'],
  ["img-src *", 'pass', `Content-Security-Policy: ${STRICT}`],
  [null, 'fail/high', `Content-Security-Policy-Report-Only: ${STRICT}`]
]);

test('CSP reports each missing directive that has no fallback', () => {
  const text = finding(html("Content-Security-Policy: default-src 'self'"), 'content-security-policy').exposures.join(' ');
  for (const name of ['frame-ancestors', 'base-uri', 'form-action', 'object-src']) {
    assert.ok(text.includes(`${name} is missing`), name);
  }
});

table('x-frame-options', 'X-Frame-Options', [
  [null, 'fail/medium'],
  [null, 'pass', "Content-Security-Policy: frame-ancestors 'none'"],
  [null, 'fail/medium', 'Content-Security-Policy: frame-ancestors *'],
  ['DENY', 'pass'],
  ['deny', 'pass'],
  ['SAMEORIGIN', 'pass'],
  ['ALLOW-FROM https://a.example', 'fail/medium'],
  ['ALLOWALL', 'fail/medium'],
  ['DENY', 'warning/low', 'X-Frame-Options: SAMEORIGIN']
]);

table('x-content-type-options', 'X-Content-Type-Options', [
  [null, 'fail/medium'],
  ['nosniff', 'pass'],
  ['NoSniff', 'pass'],
  ['none', 'fail/medium']
]);

table('referrer-policy', 'Referrer-Policy', [
  [null, 'warning/low'],
  ['strict-origin-when-cross-origin', 'pass'],
  ['no-referrer', 'pass'],
  ['same-origin', 'pass'],
  ['strict-origin', 'pass'],
  ['origin', 'warning/low'],
  ['origin-when-cross-origin', 'warning/low'],
  ['no-referrer-when-downgrade', 'warning/medium'],
  ['unsafe-url', 'fail/medium'],
  ['bogus', 'warning/low'],
  ['unsafe-url, no-referrer, bogus', 'pass']
]);

table('permissions-policy', 'Permissions-Policy', [
  [null, 'warning/low'],
  ['geolocation=(), camera=(), microphone=()', 'pass'],
  ['geolocation=(self), camera=self, microphone=(self "https://a.example"), usb=()', 'pass'],
  ['geolocation=(), camera=()', 'warning/low'],
  ['geolocation=*, camera=(), microphone=()', 'warning/low'],
  ['geolocation=(), camera=(), microphone=(), usb=(*)', 'warning/low'],
  ["geolocation 'none'; camera 'none'", 'fail/low'],
  ['geolocation=()', 'pass', 'Permissions-Policy: camera=(), microphone=()']
]);

table('cross-origin-opener-policy', 'Cross-Origin-Opener-Policy', [
  [null, 'warning/low'],
  ['same-origin', 'pass'],
  ['same-origin; report-to="coop"', 'pass'],
  ['same-origin-allow-popups', 'warning/low'],
  ['noopener-allow-popups', 'warning/low'],
  ['unsafe-none', 'warning/low'],
  ['Same-Origin', 'fail/low'],
  ['same-origin', 'fail/low', 'Cross-Origin-Opener-Policy: same-origin']
]);

table('cross-origin-embedder-policy', 'Cross-Origin-Embedder-Policy', [
  [null, 'warning/low'],
  ['require-corp', 'pass'],
  ['credentialless', 'pass'],
  ['unsafe-none', 'warning/low'],
  ['bogus', 'fail/low']
]);

table('cross-origin-resource-policy', 'Cross-Origin-Resource-Policy', [
  [null, 'warning/low'],
  ['same-origin', 'pass'],
  ['same-site', 'pass'],
  ['cross-origin', 'warning/low'],
  ['SAME-ORIGIN', 'fail/low']
]);

table('access-control-allow-origin', 'Access-Control-Allow-Origin', [
  [null, 'pass'],
  ['*', 'warning/low'],
  ['*', 'fail/high', 'Access-Control-Allow-Credentials: true'],
  ['null', 'fail/medium'],
  ['null', 'fail/high', 'Access-Control-Allow-Credentials: true'],
  ['https://a.example', 'pass', 'Vary: Accept-Encoding, origin'],
  ['https://a.example', 'pass', 'Vary: *'],
  ['https://a.example', 'warning/medium'],
  ['http://a.example', 'warning/medium', 'Vary: Origin'],
  ['http://a.example', 'warning/high', 'Vary: Origin', 'Access-Control-Allow-Credentials: true'],
  ['https://a.example, https://b.example', 'warning/low'],
  ['https://a.example/', 'warning/low']
]);

table('access-control-allow-credentials', 'Access-Control-Allow-Credentials', [
  [null, 'pass'],
  ['true', 'fail/high', 'Access-Control-Allow-Origin: *'],
  ['true', 'fail/high', 'Access-Control-Allow-Origin: null'],
  ['true', 'pass', 'Access-Control-Allow-Origin: https://a.example'],
  ['true', 'warning/low'],
  ['True', 'warning/low', 'Access-Control-Allow-Origin: *'],
  ['false', 'warning/low']
]);

table('cache-control', 'Cache-Control', [
  [null, 'warning/low'],
  [null, 'warning/medium', 'Set-Cookie: a=b'],
  ['no-store', 'pass'],
  ['no-store, max-age=0', 'pass'],
  ['private, max-age=60', 'pass'],
  ['no-cache', 'warning/low'],
  ['public, max-age=60', 'warning/low'],
  ['public, max-age=60', 'fail/medium', 'Set-Cookie: a=b'],
  ['max-age=0', 'pass', 'Cache-Control: no-store']
]);

test('Cache-Control does not apply to static resources without cookies', () => {
  assert.equal(verdict(response(['Content-Type: text/css']), 'cache-control'), 'not-applicable');
  assert.equal(verdict(response(['Content-Type: text/css', 'Set-Cookie: a=b']), 'cache-control'), 'warning/medium');
});

table('set-cookie', 'Set-Cookie', [
  [null, 'not-applicable'],
  ['__Host-SessionID=x; Secure; HttpOnly; SameSite=Strict; Path=/', 'pass'],
  ['a=b; Secure; HttpOnly; SameSite=Lax', 'pass'],
  ['a=b; HttpOnly; SameSite=Lax', 'fail/high'],
  ['a=b; Secure; SameSite=Lax', 'warning/medium'],
  ['a=b; Secure; HttpOnly', 'warning/low'],
  ['a=b; Secure; HttpOnly; SameSite=None', 'warning/low'],
  ['a=b; Secure; HttpOnly; SameSite=Sometimes', 'warning/low'],
  ['a=b; Secure; HttpOnly; SameSite=Lax; Domain=a.example', 'warning/low'],
  ['__Host-a=b; Secure; HttpOnly; SameSite=Lax; Path=/x', 'fail/medium'],
  ['__Host-a=b; Secure; HttpOnly; SameSite=Lax; Path=/; Domain=a.example', 'fail/medium'],
  ['__SECURE-a=b; HttpOnly; SameSite=Lax', 'fail/high'],
  ['__Http-a=b; Secure; SameSite=Lax', 'fail/medium'],
  ['__Host-Http-a=b; Secure; HttpOnly; SameSite=Lax; Path=/', 'pass'],
  ['a=; Max-Age=0', 'pass'],
  ['a=; Expires=Thu, 01 Jan 1970 00:00:00 GMT', 'pass'],
  ['a=b; Expires=nonsense', 'fail/high'],
  ['novalue; Secure', 'warning/low']
]);

test('Set-Cookie evaluates every cookie and never shows a value', () => {
  const result = finding(html('Set-Cookie: one=topsecret1; Secure', 'Set-Cookie: two=topsecret2; HttpOnly'), 'set-cookie');
  assert.ok(result.exposures.some((text) => text.startsWith('one: HttpOnly')));
  assert.ok(result.exposures.some((text) => text.startsWith('two: Secure')));
  assert.equal(JSON.stringify(result).includes('topsecret'), false);
  assert.equal(result.observed[0], 'one=[value hidden, 10 characters]; Secure');
});

describe('content-type', () => {
  for (const [value, expected] of [
    ['text/html; charset=UTF-8', 'pass'],
    ['text/html', 'warning/medium'],
    ['text/html; charset=iso-8859-1', 'warning/low'],
    ['application/json', 'pass'],
    ['html', 'fail/medium']
  ]) {
    test(`${value} is ${expected}`, () => assert.equal(verdict(response([`Content-Type: ${value}`]), 'content-type'), expected));
  }
  test('absent is fail', () => assert.equal(verdict(response([]), 'content-type'), 'fail/medium'));
  test('conflicting values are flagged', () => {
    assert.equal(verdict(response(['Content-Type: text/html', 'Content-Type: text/plain']), 'content-type'), 'warning/medium');
  });
});

table('x-xss-protection', 'X-XSS-Protection', [
  [null, 'pass'], ['0', 'pass'], ['1', 'fail/low'], ['1; mode=block', 'fail/low'], ['', 'fail/low']
]);

table('expect-ct', 'Expect-CT', [[null, 'pass'], ['max-age=0', 'warning/low']]);
table('public-key-pins', 'Public-Key-Pins', [[null, 'pass'], ['max-age=1', 'warning/low']]);
table('public-key-pins', 'Public-Key-Pins-Report-Only', [['max-age=1', 'warning/low']]);
table('server', 'Server', [[null, 'pass'], ['webserver', 'pass'], ['nginx', 'warning/info'], ['nginx/1.24.0', 'warning/low']]);
table('x-powered-by', 'X-Powered-By', [[null, 'pass'], ['Express', 'warning/low']]);
table('x-aspnet-version', 'X-AspNet-Version', [[null, 'pass'], ['4.0.30319', 'warning/low']]);
table('x-aspnetmvc-version', 'X-AspNetMvc-Version', [[null, 'pass'], ['5.2', 'warning/low']]);
table('x-generator', 'X-Generator', [[null, 'pass'], ['Drupal 10', 'warning/low']]);
table('other-disclosure', 'X-Varnish-Backend', [[null, 'pass'], ['web01', 'warning/low']]);

table('repeated-headers', 'X-Frame-Options', [
  ['DENY', 'pass'],
  ['DENY', 'fail/medium', 'X-Frame-Options: SAMEORIGIN'],
  ['DENY', 'warning/low', 'X-Frame-Options: DENY']
]);
