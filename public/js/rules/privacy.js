import { parseDictionary } from '../syntax/structured.js';
import { inDocuments, always } from './applicability.js';
import { absent, fail, warning } from './issue.js';
import { cheatSheet, mdn, secureHeaders } from './references.js';

const REFERRER_POLICIES = new Map([
  ['no-referrer', null],
  ['same-origin', null],
  ['strict-origin', null],
  ['strict-origin-when-cross-origin', null],
  ['origin', warning('low', 'The origin is sent even from HTTPS to HTTP destinations, so a network observer can see which site the user came from.')],
  ['origin-when-cross-origin', warning('low', 'The origin is sent even from HTTPS to HTTP destinations, so a network observer can see which site the user came from.')],
  ['no-referrer-when-downgrade', warning('medium', 'Full URLs, including path and query, are sent to other HTTPS sites. Tokens or identifiers in URLs leak to third parties.')],
  ['unsafe-url', fail('medium', 'Full URLs, including path and query, are sent to every destination, even over plain HTTP. Tokens or identifiers in URLs leak.')]
]);

const SENSITIVE_FEATURES = ['geolocation', 'camera', 'microphone'];

function evaluateReferrer({ field }) {
  if (!field) {
    return absent('warning');
  }
  const tokens = field.combined.split(',').map((token) => token.trim().toLowerCase());
  const effective = tokens.filter((token) => REFERRER_POLICIES.has(token)).pop();
  if (effective === undefined) {
    return { issues: [warning('low', 'No recognized policy is present, so the browser default applies. Older browsers default to sending full URLs to other HTTPS sites.')] };
  }
  const issue = REFERRER_POLICIES.get(effective);
  return {
    issues: issue ? [issue] : [],
    notes: tokens.length > 1 ? [`Several values are listed. The last recognized one applies: ${effective}.`] : [],
    residual: [effective === 'no-referrer' || effective === 'same-origin'
      ? 'Other sites receive no referrer. URLs can still leak through page content or scripts.'
      : 'Other HTTPS sites learn the origin the user came from, but not the path or query.']
  };
}

function allowsEveryOrigin(member) {
  if (member.type === 'list') {
    return member.value.some((item) => item.type === 'token' && item.value === '*');
  }
  return member.type === 'token' && member.value === '*';
}

const isRestriction = (member) =>
  member !== undefined && !allowsEveryOrigin(member) &&
  (member.type === 'list' || (member.type === 'token' && member.value === 'self'));

function evaluatePermissions({ field }) {
  if (!field) {
    return absent('warning');
  }
  const members = parseDictionary(field.combined);
  if (!members || members.size === 0) {
    return { issues: [fail('low', "The value is not valid Permissions-Policy syntax, so browsers ignore all of it. The older Feature-Policy form, such as camera 'none', is a common cause.")] };
  }
  const issues = [];
  const open = SENSITIVE_FEATURES.filter((name) => !isRestriction(members.get(name)));
  const wide = [...members.keys()].filter((name) =>
    !SENSITIVE_FEATURES.includes(name) && allowsEveryOrigin(members.get(name)));
  if (open.length > 0) {
    issues.push(warning('low', `Not restricted: ${open.join(', ')}. Injected script, or a frame the page delegates to, can request access to these features.`));
  }
  if (wide.length > 0) {
    issues.push(warning('low', `Allowed for every origin: ${wide.join(', ')}. Any framed third party can use these features.`));
  }
  return {
    issues,
    notes: ['MDN marks this header as experimental. Browsers without support ignore it.'],
    residual: ['Features not named in the policy keep the browser default.']
  };
}

const evaluateXssProtection = ({ field }) => {
  if (!field || field.values.every((value) => value === '0')) {
    return { residual: ['Protection against XSS must come from output encoding and CSP.'] };
  }
  return { issues: [{ status: 'fail' }] };
};

export const privacyRules = [
  {
    id: 'referrer-policy',
    header: 'Referrer-Policy',
    fields: ['referrer-policy'],
    applies: inDocuments,
    evaluate: evaluateReferrer,
    severity: 'low',
    exposure: 'The browser default applies. Current browsers send only the origin to other sites, but older ones send full URLs, including any tokens in the query.',
    recommended: 'strict-origin-when-cross-origin, or no-referrer',
    remediation: 'Set the policy explicitly. Choose no-referrer when no downstream site needs referrer data.',
    difference: 'The cheat sheet recommends strict-origin-when-cross-origin. The Secure Headers Project recommends no-referrer, which is stricter. Both are accepted.',
    references: [cheatSheet, secureHeaders, mdn('Referrer-Policy')]
  },
  {
    id: 'permissions-policy',
    header: 'Permissions-Policy',
    fields: ['permissions-policy'],
    applies: inDocuments,
    evaluate: evaluatePermissions,
    severity: 'low',
    exposure: 'Browser features such as camera, microphone and geolocation keep their defaults. Script injected into the page can request them in the name of this site.',
    recommended: 'geolocation=(), camera=(), microphone=()',
    remediation: 'Disable every feature the site does not use, and list only the origins that need the others.',
    difference: 'The cheat sheet example disables geolocation, camera and microphone. The Secure Headers Project publishes a longer list. Restricting at least those three is accepted.',
    references: [cheatSheet, secureHeaders, mdn('Permissions-Policy')]
  },
  {
    id: 'x-xss-protection',
    header: 'X-XSS-Protection',
    fields: ['x-xss-protection'],
    applies: always,
    evaluate: evaluateXssProtection,
    severity: 'low',
    exposure: 'The value turns on a retired browser filter. In old browsers that filter can be abused to disable legitimate scripts and create XSS in otherwise safe pages.',
    recommended: '0, or remove the header',
    remediation: 'Remove the header or set it to 0, and rely on a CSP that blocks inline script.',
    difference: 'The cheat sheet accepts either omitting the header or sending 0. The Secure Headers Project recommends sending 0. Both are accepted.',
    references: [cheatSheet, secureHeaders, mdn('X-XSS-Protection')]
  }
];
