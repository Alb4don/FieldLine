import { findField } from '../core/parser.js';
import {
  hasNonceOrHash, isBroad, isDenied, isSubdomainWildcard, parsePolicies, sourceList
} from '../syntax/csp.js';
import { inDocuments } from './applicability.js';
import { isFramingBlocked } from './framing.js';
import { fail, warning } from './issue.js';
import { bestPractices, cheatSheet, cspSheet, mdn, secureHeaders } from './references.js';

const FETCH_DIRECTIVES = [
  'child-src', 'connect-src', 'default-src', 'fenced-frame-src', 'font-src', 'frame-src', 'img-src',
  'manifest-src', 'media-src', 'object-src', 'prefetch-src', 'script-src', 'script-src-attr',
  'script-src-elem', 'style-src', 'style-src-attr', 'style-src-elem', 'worker-src'
];

const KNOWN_DIRECTIVES = new Set([
  ...FETCH_DIRECTIVES, 'base-uri', 'block-all-mixed-content', 'form-action', 'frame-ancestors',
  'plugin-types', 'report-to', 'report-uri', 'require-trusted-types-for', 'sandbox', 'trusted-types',
  'upgrade-insecure-requests'
]);

const NON_SCRIPT_FETCH = FETCH_DIRECTIVES.filter((name) =>
  !name.startsWith('script-src') && name !== 'object-src' && name !== 'default-src');

const BARE_KEYWORDS = new Set([
  'none', 'self', 'strict-dynamic', 'unsafe-eval', 'unsafe-hashes', 'unsafe-inline', 'wasm-unsafe-eval'
]);

const elementScripts = (policy) => sourceList(policy, 'script-src-elem', 'script-src', 'default-src');

const attributeScripts = (policy) => sourceList(policy, 'script-src-attr', 'script-src', 'default-src');

const evalScripts = (policy) => sourceList(policy, 'script-src', 'default-src');

const allowsInline = (sources) => sources === null || (
  sources.includes("'unsafe-inline'") && !hasNonceOrHash(sources) && !sources.includes("'strict-dynamic'"));

const allowsAnyHost = (sources) => sources === null || (
  !sources.includes("'strict-dynamic'") && sources.some((source) => isBroad(source) || source === 'data:'));

const allowsAnySubdomain = (sources) => sources === null || (
  !sources.includes("'strict-dynamic'") && sources.some(isSubdomainWildcard));

const isLimited = (sources) => sources !== null && !sources.some(isBroad);

const restrictsScript = (policy) => elementScripts(policy) !== null && attributeScripts(policy) !== null;

const CHECKS = [
  {
    closed: restrictsScript,
    issue: () => fail('high', 'Neither script-src nor default-src restricts scripts, so injected script from any origin can run.')
  },
  {
    after: restrictsScript,
    closed: (policy) => !allowsInline(elementScripts(policy)) && !allowsInline(attributeScripts(policy)),
    issue: () => fail('high', "'unsafe-inline' applies to scripts. Injected script elements or event-handler attributes run, which removes most of the protection against XSS.")
  },
  {
    after: restrictsScript,
    closed: (policy) => !allowsAnyHost(elementScripts(policy)),
    issue: () => fail('high', 'The script sources include a wildcard, a whole scheme or data:, so an attacker can load script from a location they control.')
  },
  {
    after: restrictsScript,
    closed: (policy) => {
      const sources = evalScripts(policy);
      return sources !== null && !sources.includes("'unsafe-eval'");
    },
    issue: () => warning('medium', "'unsafe-eval' lets eval(), new Function() and string timers run, so attacker-controlled strings that reach them execute as code.")
  },
  {
    after: restrictsScript,
    closed: (policy) => !allowsAnySubdomain(elementScripts(policy)),
    issue: () => warning('low', 'A wildcard subdomain is a script source. One hijacked or user-content subdomain is enough to serve script to this page.')
  },
  {
    closed: (policy) => isLimited(sourceList(policy, 'object-src', 'default-src')),
    issue: () => warning('medium', 'object-src is missing or unrestricted and default-src does not cover it, so object and embed elements can load content from any origin.')
  },
  {
    after: (policy) => isLimited(sourceList(policy, 'object-src', 'default-src')),
    closed: (policy) => isDenied(sourceList(policy, 'object-src', 'default-src')) || sourceList(policy, 'object-src') !== null,
    issue: () => warning('low', "object-src is missing. It inherits default-src, which still permits object and embed content from the listed sources instead of 'none'.")
  },
  {
    closed: (policy) => isLimited(sourceList(policy, 'base-uri')),
    issue: () => warning('medium', 'base-uri is missing or unrestricted and has no fallback. An injected base element can redirect relative script and link URLs to another origin.')
  },
  {
    closed: (policy) => isLimited(sourceList(policy, 'form-action')),
    issue: () => warning('medium', 'form-action is missing or unrestricted and has no fallback. An injected or altered form can submit user data to another origin.')
  },
  {
    closed: (policy) => isLimited(sourceList(policy, 'frame-ancestors')),
    issue: ({ response }) => isFramingBlocked(response)
      ? warning('low', 'frame-ancestors is missing or unrestricted. Framing control rests on X-Frame-Options, which cannot list specific allowed origins.')
      : warning('medium', 'frame-ancestors is missing or unrestricted and has no fallback. Any site can frame the page and attempt clickjacking.')
  },
  {
    closed: (policy) => sourceList(policy, 'default-src') !== null,
    issue: () => warning('low', 'default-src is missing, so every resource type without its own directive can load from any origin.')
  },
  {
    closed: (policy) => {
      const sources = [
        sourceList(policy, 'style-src-elem', 'style-src', 'default-src'),
        sourceList(policy, 'style-src-attr', 'style-src', 'default-src')
      ];
      return sources.every((list) => list === null || !list.includes("'unsafe-inline'") || hasNonceOrHash(list));
    },
    issue: () => warning('low', "'unsafe-inline' applies to styles. Injected CSS can restyle the page or leak attribute values through selectors.")
  }
];

function broadDirectives(policies) {
  return NON_SCRIPT_FETCH.filter((name) => policies.every((policy) => {
    const sources = sourceList(policy, name);
    return sources !== null && sources.some(isBroad);
  }));
}

function syntaxIssues(policies) {
  const directives = policies.flatMap((policy) => policy.directives);
  const issues = [];
  if (directives.some((directive) => !KNOWN_DIRECTIVES.has(directive.name))) {
    issues.push(warning('low', 'At least one directive name is not recognized. Browsers ignore it, so the restriction it was meant to add does not exist.'));
  }
  const bare = directives.some((directive) =>
    FETCH_DIRECTIVES.concat('base-uri', 'form-action', 'frame-ancestors').includes(directive.name) &&
    directive.values.some((value) => BARE_KEYWORDS.has(value.toLowerCase())));
  if (bare) {
    issues.push(warning('medium', 'A keyword such as self or none is written without single quotes. Browsers read it as a host name, so the intended rule is not applied.'));
  }
  if (policies.some((policy) => policy.duplicates.length > 0)) {
    issues.push(warning('low', 'A directive is repeated in the same policy. Browsers use the first occurrence and ignore the rest.'));
  }
  return issues;
}

function evaluateCsp({ field, response }) {
  const reportOnly = findField(response, 'content-security-policy-report-only');
  const policies = field ? parsePolicies(field.combined) : [];
  if (policies.length === 0) {
    return {
      issues: [{ status: 'fail' }],
      notes: reportOnly ? ['Only Content-Security-Policy-Report-Only is effective here. It reports violations but blocks nothing.'] : []
    };
  }
  const issues = CHECKS
    .filter((check) => !check.after || policies.some(check.after))
    .filter((check) => !policies.some(check.closed))
    .map((check) => check.issue({ response }));
  const broad = broadDirectives(policies);
  if (broad.length > 0) {
    issues.push(warning('low', `Wildcard or whole-scheme sources in ${broad.join(', ')} let injected markup load from, or send data to, almost any host.`));
  }
  return {
    issues: [...issues, ...syntaxIssues(policies)],
    notes: policies.length > 1
      ? ['Several policies are present. Browsers enforce all of them, so a gap is reported only when no single policy closes it.']
      : [],
    residual: ['CSP limits the impact of injection but does not remove it. Allowed hosts that serve JSONP or script libraries can still be abused.']
  };
}

export const cspRules = [
  {
    id: 'content-security-policy',
    header: 'Content-Security-Policy',
    fields: ['content-security-policy', 'content-security-policy-report-only'],
    applies: inDocuments,
    evaluate: evaluateCsp,
    severity: 'high',
    exposure: 'No enforced policy limits what the page may load or run. An injected script executes with full access to the origin, and framing, base and form targets are unrestricted.',
    recommended: "default-src 'self'; form-action 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests",
    remediation: "Start from the recommended value, test it with Content-Security-Policy-Report-Only, then enforce it. Replace 'unsafe-inline' with nonces or hashes.",
    difference: "The HTTP Headers Cheat Sheet gives no fixed value and defers to the CSP Cheat Sheet, which favours nonces or hashes with 'strict-dynamic'. The Secure Headers Project publishes the baseline shown here. Both approaches are accepted.",
    references: [cheatSheet, cspSheet, secureHeaders, bestPractices, mdn('Content-Security-Policy')]
  }
];
