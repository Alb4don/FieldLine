import { parseTokenItem } from '../syntax/structured.js';
import { inDocuments, withContent } from './applicability.js';
import { absent, fail, warning } from './issue.js';
import { cheatSheet, mdn, secureHeaders } from './references.js';

const COOP_VALUES = new Set(['same-origin', 'same-origin-allow-popups', 'noopener-allow-popups', 'unsafe-none']);

const COEP_VALUES = new Set(['require-corp', 'credentialless', 'unsafe-none']);

const CORP_VALUES = new Set(['same-origin', 'same-site', 'cross-origin']);

function tokenOf(field, allowed) {
  const token = parseTokenItem(field.combined);
  return token !== null && allowed.has(token) ? token : null;
}

function evaluateCoop({ field }) {
  if (!field) {
    return absent('warning');
  }
  const token = tokenOf(field, COOP_VALUES);
  if (token === null) {
    return { issues: [fail('low', 'The value is not valid, so browsers apply unsafe-none. Cross-origin pages keep a reference to this window.')] };
  }
  if (token === 'unsafe-none') {
    return { issues: [warning('low', 'unsafe-none is the default. Cross-origin pages that open this one, or are opened by it, keep a window reference.')] };
  }
  if (token !== 'same-origin') {
    return { issues: [warning('low', `${token} isolates the page from openers, but pop-ups it opens can stay in the same browsing context group and keep a reference to it.`)] };
  }
  return { residual: ['Cross-origin isolation also needs a suitable Cross-Origin-Embedder-Policy.'] };
}

function evaluateCoep({ field }) {
  if (!field) {
    return absent('warning');
  }
  const token = tokenOf(field, COEP_VALUES);
  if (token === null) {
    return { issues: [fail('low', 'The value is not valid, so browsers apply unsafe-none. Cross-origin resources load without having opted in.')] };
  }
  if (token === 'unsafe-none') {
    return { issues: [warning('low', 'unsafe-none is the default. Cross-origin resources load without having opted in, so the page cannot be cross-origin isolated.')] };
  }
  return {
    notes: token === 'credentialless'
      ? ['Both OWASP sources recommend require-corp. credentialless is accepted because it removes credentials from cross-origin no-cors requests.']
      : [],
    residual: ['Resources that opt in through CORP or CORS still share the page process.']
  };
}

function evaluateCorp({ field }) {
  if (!field) {
    return absent('warning');
  }
  if (!CORP_VALUES.has(field.combined)) {
    return { issues: [fail('low', 'The value is not exactly same-origin, same-site or cross-origin, so browsers ignore it. Any site can embed this response.')] };
  }
  if (field.combined === 'cross-origin') {
    return { issues: [warning('low', 'cross-origin lets any site embed this response. That is suitable only for resources meant to be public.')] };
  }
  return {
    residual: field.combined === 'same-site'
      ? ['Other subdomains of the same site can still embed this response.']
      : ['CORP covers no-cors requests only. CORS headers decide cross-origin reads in cors mode.']
  };
}

export const isolationRules = [
  {
    id: 'cross-origin-opener-policy',
    header: 'Cross-Origin-Opener-Policy',
    fields: ['cross-origin-opener-policy'],
    applies: inDocuments,
    evaluate: evaluateCoop,
    severity: 'low',
    exposure: 'A cross-origin page that opens this one keeps a window reference. It can navigate the window or probe it for side-channel leaks (XS-Leaks, Spectre-class attacks).',
    recommended: 'same-origin',
    remediation: 'Send same-origin on documents. Use same-origin-allow-popups only if sign-in or payment pop-ups require it.',
    references: [cheatSheet, secureHeaders, mdn('Cross-Origin-Opener-Policy')]
  },
  {
    id: 'cross-origin-embedder-policy',
    header: 'Cross-Origin-Embedder-Policy',
    fields: ['cross-origin-embedder-policy'],
    applies: inDocuments,
    evaluate: evaluateCoep,
    severity: 'low',
    exposure: 'The document can load cross-origin resources that never agreed to be embedded, so it cannot be cross-origin isolated.',
    recommended: 'require-corp',
    remediation: 'Enable it only after every cross-origin resource sends CORP or is loaded with CORS. Otherwise those resources stop loading.',
    references: [cheatSheet, secureHeaders, mdn('Cross-Origin-Embedder-Policy')]
  },
  {
    id: 'cross-origin-resource-policy',
    header: 'Cross-Origin-Resource-Policy',
    fields: ['cross-origin-resource-policy'],
    applies: withContent,
    evaluate: evaluateCorp,
    severity: 'low',
    exposure: 'Any site can embed this response in a no-cors request. Its bytes may then enter an attacker-controlled process, where side-channel attacks can read them.',
    recommended: 'same-origin, or same-site',
    remediation: 'Use same-origin by default, same-site when subdomains share resources, and cross-origin only for public assets.',
    difference: 'The cheat sheet recommends same-site. The Secure Headers Project recommends same-origin, which is stricter. Both are accepted.',
    references: [cheatSheet, secureHeaders, mdn('Cross-Origin-Resource-Policy')]
  }
];
