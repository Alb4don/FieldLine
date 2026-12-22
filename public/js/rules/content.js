import { parseDirectives } from '../syntax/directives.js';
import { parseMediaType } from '../syntax/media-type.js';
import { notApplicable, withContent } from './applicability.js';
import { absent, fail, warning } from './issue.js';
import { cheatSheet, mdn, rfc, secureHeaders } from './references.js';

function evaluateTypeOptions({ field }) {
  if (!field) {
    return absent('fail');
  }
  if (field.combined.split(',')[0].trim().toLowerCase() !== 'nosniff') {
    return { issues: [fail('medium', 'The value is not nosniff, so browsers ignore it and may still guess the content type.')] };
  }
  return { residual: ['nosniff relies on a correct Content-Type. A wrong declared type is still obeyed.'] };
}

function evaluateContentType({ field }) {
  if (!field) {
    return absent('fail');
  }
  if (field.disposition === 'conflicting') {
    return { issues: [warning('medium', 'Several different Content-Type values are sent, so clients can disagree on how to interpret the content.')] };
  }
  const type = parseMediaType(field.values[0]);
  if (!type) {
    return { issues: [fail('medium', 'The value is not a valid media type. Browsers fall back to sniffing, which can turn an upload into active content.')] };
  }
  if (type.essence !== 'text/html') {
    return { residual: ['The declared type must match the real content. The headers alone cannot confirm that.'] };
  }
  if (type.charset === null) {
    return { issues: [warning('medium', 'No charset is declared for HTML. A browser that guesses the encoding can interpret harmless bytes as markup, which enables encoding-based XSS.')] };
  }
  if (type.charset !== 'utf-8') {
    return { issues: [warning('low', 'The charset is not UTF-8. Filters and the browser may decode the same bytes differently.')] };
  }
  return { residual: ['The declared type must match the real content. The headers alone cannot confirm that.'] };
}

function cacheApplies(context) {
  if (context.kind === 'bodyless') {
    return withContent(context);
  }
  if (context.kind === 'subresource' && !context.setsCookies) {
    return notApplicable('Not applicable: static resources are normally meant to be cached, and this response sets no cookie.');
  }
  return withContent(context.kind === 'redirect' && context.setsCookies ? { kind: 'document' } : context);
}

function evaluateCache({ field, context }) {
  const severity = context.setsCookies ? 'medium' : 'low';
  if (!field) {
    return { issues: [{ status: 'warning', severity }] };
  }
  const names = new Set(parseDirectives(field.combined, ',').map((directive) => directive.name));
  if (names.has('no-store')) {
    return { residual: ['no-store does not clear copies stored earlier and does not govern the service worker Cache API.'] };
  }
  const shared = names.has('public') || names.has('s-maxage');
  if (shared && context.setsCookies) {
    return { issues: [fail('medium', 'The response sets a cookie and also permits shared caching. A proxy or CDN may store it and serve one user\'s response to another.')] };
  }
  if (shared) {
    return { issues: [warning('low', 'Shared caches may store this response. That is safe only if it never contains personal or session-specific data.')] };
  }
  if (names.has('private')) {
    return { residual: ['The browser may keep a copy on disk, which other users of the same device could read. Use no-store for sensitive content.'] };
  }
  return { issues: [warning(severity, 'Neither no-store nor private is present, so browser and shared caches may keep a copy. no-cache and max-age do not prevent storage.')] };
}

export const contentRules = [
  {
    id: 'x-content-type-options',
    header: 'X-Content-Type-Options',
    fields: ['x-content-type-options'],
    applies: withContent,
    evaluate: evaluateTypeOptions,
    severity: 'medium',
    exposure: 'Browsers may guess a type other than the declared one. A file uploaded as an image or text can then run as HTML or script.',
    recommended: 'nosniff',
    remediation: 'Send nosniff on every response that carries content, together with an accurate Content-Type.',
    references: [cheatSheet, secureHeaders, mdn('X-Content-Type-Options')]
  },
  {
    id: 'content-type',
    header: 'Content-Type',
    fields: ['content-type'],
    applies: withContent,
    evaluate: evaluateContentType,
    severity: 'medium',
    exposure: 'The browser must guess what the content is. Untrusted content may be interpreted as HTML and run script in this origin.',
    recommended: 'text/html; charset=UTF-8 (use the media type that matches the content)',
    remediation: 'Declare the exact media type of each response, and add charset=UTF-8 to HTML.',
    references: [cheatSheet, mdn('Content-Type'), rfc(9110, '8.3')]
  },
  {
    id: 'cache-control',
    header: 'Cache-Control',
    fields: ['cache-control'],
    applies: cacheApplies,
    evaluate: evaluateCache,
    severity: 'low',
    exposure: 'Default caching rules apply. Personal content may stay in the browser cache or in an intermediary after the session ends.',
    recommended: 'no-store, max-age=0 for sensitive responses',
    remediation: 'Use no-store for sensitive content and private for user-specific content that may be cached. Mark only public content as public.',
    difference: 'The cheat sheet uses no-store for sensitive responses and allows private for user-specific ones. The Secure Headers Project recommends no-store, max-age=0. All are accepted.',
    references: [cheatSheet, secureHeaders, mdn('Cache-Control'), rfc(9111, '5.2.2')]
  }
];
