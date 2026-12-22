import { findField } from '../core/parser.js';
import { isBroad, parsePolicies, sourceList } from '../syntax/csp.js';
import { inDocuments } from './applicability.js';
import { absent, fail, warning } from './issue.js';
import { cheatSheet, mdn, secureHeaders } from './references.js';

const VALID = new Set(['deny', 'sameorigin']);

const frameValues = (field) =>
  field.combined.split(',').map((value) => value.trim().toLowerCase());

export function isFramingBlocked(response) {
  const field = findField(response, 'x-frame-options');
  return field !== null && frameValues(field).some((value) => VALID.has(value));
}

function hasFrameAncestors(response) {
  const field = findField(response, 'content-security-policy');
  return field !== null && parsePolicies(field.combined).some((policy) => {
    const sources = sourceList(policy, 'frame-ancestors');
    return sources !== null && !sources.some(isBroad);
  });
}

function evaluateFrameOptions({ field, response }) {
  const covered = hasFrameAncestors(response);
  const notes = covered
    ? ['CSP frame-ancestors is present and takes precedence in browsers that support it.']
    : [];
  if (!field) {
    return covered
      ? { notes, residual: ['Only browsers without frame-ancestors support stay exposed to framing.'] }
      : absent('fail');
  }
  const values = frameValues(field);
  const distinct = new Set(values);
  if (distinct.size > 1) {
    return {
      issues: [warning('low', 'Conflicting values are sent. Current browsers may block framing entirely, and older ones may pick either value.')],
      notes
    };
  }
  if (!VALID.has(values[0])) {
    const text = values[0].startsWith('allow-from')
      ? 'ALLOW-FROM is obsolete. Browsers ignore the whole header, so any site can frame the page.'
      : 'The value is not DENY or SAMEORIGIN. Browsers ignore the header, so any site can frame the page.';
    return { issues: [covered ? warning('low', text) : fail('medium', text)], notes };
  }
  return {
    notes,
    residual: values[0] === 'sameorigin'
      ? ['Pages on the same origin can still frame this response.']
      : ['Framing is blocked. Clickjacking through pop-up windows is outside the scope of this header.']
  };
}

export const framingRules = [
  {
    id: 'x-frame-options',
    header: 'X-Frame-Options',
    fields: ['x-frame-options'],
    applies: inDocuments,
    evaluate: evaluateFrameOptions,
    severity: 'medium',
    exposure: 'Any site can load this page in a frame and trick users into clicking hidden controls (clickjacking).',
    recommended: 'DENY',
    remediation: "Prefer CSP frame-ancestors 'none' or an explicit list, and keep X-Frame-Options for older browsers.",
    difference: 'Both sources recommend DENY; the Secure Headers Project writes it in lower case, and the value is case-insensitive. SAMEORIGIN is accepted when same-origin framing is needed.',
    references: [cheatSheet, secureHeaders, mdn('X-Frame-Options')]
  }
];
