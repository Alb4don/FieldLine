import { isDigits } from '../core/chars.js';
import { parseDirectives } from '../syntax/directives.js';
import { onRedirectReduced } from './applicability.js';
import { absent, fail, warning } from './issue.js';
import { cheatSheet, mdn, rfc, secureHeaders } from './references.js';

const YEAR = 31536000;
const RECOMMENDED_AGE = 63072000;

function evaluateHsts({ field }) {
  if (!field) {
    return absent('fail');
  }
  const directives = parseDirectives(field.values[0], ';');
  const names = directives.map((directive) => directive.name);
  const age = directives.find((directive) => directive.name === 'max-age');
  if (new Set(names).size !== names.length || !age || age.value === null || !isDigits(age.value)) {
    return {
      issues: [fail('high', 'The value is not valid HSTS syntax, so browsers ignore it. The host is as exposed to HTTP downgrade as if the header were missing.')]
    };
  }
  const seconds = Number(age.value);
  if (seconds === 0) {
    return {
      issues: [fail('high', 'max-age=0 tells browsers to forget the HSTS policy, so later plain HTTP requests can be intercepted and downgraded.')]
    };
  }
  const issues = [];
  const notes = [];
  const subdomains = names.includes('includesubdomains');
  if (seconds < YEAR) {
    issues.push(warning('medium', `max-age is ${age.value} seconds, less than one year. Users who do not return within that window lose protection and can be downgraded to HTTP.`));
  } else if (seconds < RECOMMENDED_AGE) {
    notes.push('max-age is at least one year but below the 63072000 seconds shown by both OWASP sources.');
  }
  if (!subdomains) {
    issues.push(warning('low', 'includeSubDomains is missing. Subdomains stay reachable over HTTP, where an attacker can intercept traffic or set cookies for the parent domain.'));
  }
  if (names.includes('preload') && (!subdomains || seconds < YEAR)) {
    issues.push(warning('low', 'preload is present, but preloading also needs includeSubDomains and a max-age of at least 31536000.'));
  }
  if (field.values.length > 1) {
    notes.push('The field appears more than once. Browsers process only the first occurrence.');
  }
  return {
    issues,
    notes,
    residual: names.includes('preload')
      ? ['Preloading takes effect only after the domain is submitted and accepted; removal is slow.']
      : ['The very first visit over HTTP is not protected unless the domain is preloaded.']
  };
}

export const transportRules = [
  {
    id: 'strict-transport-security',
    header: 'Strict-Transport-Security',
    fields: ['strict-transport-security'],
    applies: onRedirectReduced('Downgraded on a redirect: the pasted text does not show the scheme, and HSTS must not be sent over plain HTTP.'),
    evaluate: evaluateHsts,
    severity: 'high',
    exposure: 'Browsers may contact the host over plain HTTP. An attacker on the network path can strip TLS, read or alter traffic, and capture cookies that lack Secure.',
    recommended: 'max-age=63072000; includeSubDomains',
    remediation: 'Send the header on every HTTPS response once all subdomains support HTTPS. Start with a short max-age during rollout.',
    difference: 'The cheat sheet example adds preload. The Secure Headers Project leaves it out on the advice of hstspreload.org. Both forms are accepted.',
    references: [cheatSheet, secureHeaders, mdn('Strict-Transport-Security'), rfc(6797, '8.1')]
  }
];
