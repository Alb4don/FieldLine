import { findField } from '../core/parser.js';
import { parseOrigin } from '../syntax/origin.js';
import { always } from './applicability.js';
import { fail, warning } from './issue.js';
import { cheatSheet, corsSheet, mdn, rfc } from './references.js';

const allowsCredentials = (response) => {
  const field = findField(response, 'access-control-allow-credentials');
  return field !== null && field.combined === 'true';
};

function variesOnOrigin(response) {
  const field = findField(response, 'vary');
  return field !== null && field.combined.split(',').some((name) =>
    ['origin', '*'].includes(name.trim().toLowerCase()));
}

function evaluateOrigin({ field, response }) {
  if (!field) {
    return { residual: ['No cross-origin read access is granted. The same-origin policy applies.'] };
  }
  const credentials = allowsCredentials(response);
  const value = field.combined;
  if (value === '*') {
    return {
      issues: [credentials
        ? fail('high', 'The wildcard is combined with Access-Control-Allow-Credentials: true. Browsers refuse credentialed reads, but any site can read the response without credentials, and the pair signals that the origin check is missing.')
        : warning('low', 'Any website can read this response from a visitor\'s browser. That is acceptable only for public data.')]
    };
  }
  if (value === 'null') {
    return {
      issues: [fail(credentials ? 'high' : 'medium', `The null origin is trusted. Any site can create a sandboxed frame with that origin and read the response${credentials ? ' with the user\'s credentials' : ''}.`)]
    };
  }
  const origin = parseOrigin(value);
  if (!origin) {
    return { issues: [warning('low', 'The value is not one valid origin, so browsers reject every cross-origin read. Such errors often lead to an unsafe workaround that echoes any Origin.')] };
  }
  const issues = [];
  if (origin.scheme === 'http') {
    issues.push(warning(credentials ? 'high' : 'medium', 'An http:// origin is trusted. A network attacker who injects script into that origin can read this response.'));
  }
  if (!variesOnOrigin(response)) {
    issues.push(warning('medium', 'Vary: Origin is missing. If the allowed origin changes with the request, a cache can serve one origin\'s permission to another. A value that never changes is not affected.'));
  }
  return {
    issues,
    notes: ['One response cannot show whether the server echoes any Origin it receives. Repeat the request with an untrusted Origin to check.'],
    residual: ['Script on the allowed origin can read this response, so an XSS flaw there exposes it.']
  };
}

function evaluateCredentials({ field, response }) {
  if (!field) {
    return { residual: ['Cross-origin script cannot read responses to credentialed requests.'] };
  }
  if (field.combined !== 'true') {
    return { issues: [warning('low', 'The only valid value is true, in lower case. Browsers ignore anything else, so the setting does not do what it appears to do.')] };
  }
  const origin = findField(response, 'access-control-allow-origin');
  if (!origin) {
    return { issues: [warning('low', 'Credentials are allowed but no origin is. The header has no effect now, and becomes effective as soon as an origin is added.')] };
  }
  if (origin.combined === '*' || origin.combined === 'null') {
    return { issues: [{ status: 'fail' }] };
  }
  return {
    notes: ['Confirm that the server matches the Origin against an exact allowlist. One response cannot prove this.'],
    residual: ['The allowed origin can read authenticated responses on behalf of the user.']
  };
}

export const corsRules = [
  {
    id: 'access-control-allow-origin',
    header: 'Access-Control-Allow-Origin',
    fields: ['access-control-allow-origin'],
    applies: always,
    evaluate: evaluateOrigin,
    severity: 'medium',
    exposure: 'The response is shared with origins beyond those that need it.',
    recommended: 'Omit the header, or send one trusted HTTPS origin together with Vary: Origin',
    remediation: 'Compare the request Origin with an exact allowlist and return only a match. Never return null, and add Vary: Origin when the value depends on the request.',
    references: [cheatSheet, corsSheet, mdn('Access-Control-Allow-Origin'), rfc(9110, '12.5.5')]
  },
  {
    id: 'access-control-allow-credentials',
    header: 'Access-Control-Allow-Credentials',
    fields: ['access-control-allow-credentials'],
    applies: always,
    evaluate: evaluateCredentials,
    severity: 'high',
    exposure: 'Credentials are enabled together with a wildcard or null origin. A null origin lets any site read authenticated data; a wildcard is refused by browsers but shows that no origin allowlist is enforced.',
    recommended: 'Omit the header, or send true only with an allowlisted origin',
    remediation: 'Enable credentials only where the application needs them, and never with * or null.',
    references: [cheatSheet, corsSheet, mdn('Access-Control-Allow-Credentials')]
  }
];
