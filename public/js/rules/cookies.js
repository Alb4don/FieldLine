import { parseSetCookie } from '../syntax/cookie.js';
import { whenPresent } from './applicability.js';
import { fail, warning } from './issue.js';
import { cheatSheet, mdn, rfc, sessionSheet } from './references.js';

const YEAR_MS = 31536000000;

const SAME_SITE = new Set(['strict', 'lax', 'none']);

const isSecure = (attributes) => attributes.has('secure');

const isHostBound = (attributes) =>
  isSecure(attributes) && !attributes.has('domain') && attributes.get('path') === '/';

const isHttpOnly = (attributes) => attributes.has('httponly');

const PREFIXES = [
  { prefix: '__host-http-', needs: 'Secure, HttpOnly, Path=/ and no Domain', met: (a) => isHostBound(a) && isHttpOnly(a) },
  { prefix: '__host-', needs: 'Secure, Path=/ and no Domain', met: isHostBound },
  { prefix: '__http-', needs: 'Secure and HttpOnly', met: (a) => isSecure(a) && isHttpOnly(a) },
  { prefix: '__secure-', needs: 'Secure', met: isSecure }
];

function isDeletion(cookie) {
  if (cookie.attributes.has('max-age')) {
    const age = Number(cookie.attributes.get('max-age'));
    return Number.isInteger(age) && age <= 0;
  }
  return cookie.attributes.has('expires') && Date.parse(cookie.attributes.get('expires')) <= YEAR_MS;
}

function sameSiteIssue(name, attributes) {
  if (!attributes.has('samesite')) {
    return warning('low', `${name}: SameSite is missing. Chromium treats it as Lax, but other browsers may send the cookie on cross-site requests, which helps CSRF.`);
  }
  const value = attributes.get('samesite').toLowerCase();
  if (!SAME_SITE.has(value)) {
    return warning('low', `${name}: the SameSite value is not recognized, so the browser default applies.`);
  }
  if (value !== 'none') {
    return null;
  }
  return isSecure(attributes)
    ? warning('low', `${name}: SameSite=None sends the cookie on cross-site requests, so CSRF defences must exist elsewhere.`)
    : fail('medium', `${name}: SameSite=None without Secure. Current browsers reject the cookie, and others send it cross-site over plain HTTP.`);
}

function cookieIssues(cookie) {
  if (!cookie.wellFormed) {
    return [warning('low', 'A Set-Cookie value has no name=value pair. Browsers handle such cookies inconsistently.')];
  }
  const { name, attributes } = cookie;
  if (isDeletion(cookie)) {
    return [];
  }
  const issues = [];
  const rule = PREFIXES.find((item) => name.toLowerCase().startsWith(item.prefix));
  if (rule && !rule.met(attributes)) {
    issues.push(fail('medium', `${name}: the name prefix requires ${rule.needs}. Browsers that support prefixes reject the cookie, and others give none of the implied guarantees.`));
  }
  if (!isSecure(attributes)) {
    issues.push(fail('high', `${name}: Secure is missing. The browser also sends the cookie over plain HTTP, where it can be captured.`));
  }
  if (!isHttpOnly(attributes)) {
    issues.push(warning('medium', `${name}: HttpOnly is missing. Script can read the cookie, so an XSS flaw can steal it. Leave it off only if page script must read the value.`));
  }
  const sameSite = sameSiteIssue(name, attributes);
  if (sameSite) {
    issues.push(sameSite);
  }
  if (attributes.has('partitioned') && !isSecure(attributes)) {
    issues.push(warning('low', `${name}: Partitioned also requires Secure, so browsers reject the cookie.`));
  }
  if (attributes.has('domain')) {
    issues.push(warning('low', `${name}: Domain is set, so every subdomain receives the cookie and a compromised subdomain can read it.`));
  }
  return issues;
}

function describe(raw, cookie) {
  const separator = raw.indexOf(';');
  const attributes = separator === -1 ? '' : raw.slice(separator);
  return `${cookie.name || '(unnamed)'}=[value hidden, ${cookie.valueLength} characters]${attributes}`;
}

function evaluateCookies({ field }) {
  const cookies = field.values.map(parseSetCookie);
  const plain = cookies.some((cookie) =>
    cookie.wellFormed && !isDeletion(cookie) && !cookie.name.startsWith('__'));
  const notes = ['Cookie values are hidden here and in exports because they may be live session tokens.'];
  if (plain) {
    notes.push('For session identifiers, OWASP recommends the __Host- name prefix, which binds the cookie to this host.');
  }
  if (cookies.some(isDeletion)) {
    notes.push('Cookies that expire immediately are treated as deletions and are not evaluated.');
  }
  return {
    issues: cookies.flatMap(cookieIssues),
    observed: field.values.map((raw, index) => describe(raw, cookies[index])),
    notes,
    residual: ['The headers do not show which cookies are sensitive or how the server validates them.']
  };
}

export const cookieRules = [
  {
    id: 'set-cookie',
    header: 'Set-Cookie',
    fields: ['set-cookie'],
    applies: whenPresent('set-cookie', 'Not applicable: this response sets no cookies.'),
    evaluate: evaluateCookies,
    severity: 'medium',
    exposure: 'Cookies without protective attributes can be read by script, captured over HTTP or sent on cross-site requests.',
    recommended: '__Host-SessionID=<value>; Secure; HttpOnly; SameSite=Strict; Path=/',
    remediation: 'Set Secure, HttpOnly and an explicit SameSite on each cookie. Omit Domain unless subdomains need it.',
    references: [cheatSheet, sessionSheet, mdn('Set-Cookie'), rfc(6265, '4.1.2')]
  }
];
