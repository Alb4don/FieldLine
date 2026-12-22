import { deepFreeze } from './freeze.js';
import { findField } from './parser.js';
import { SEVERITIES } from './registry.js';

export const STATUSES = deepFreeze(['pass', 'warning', 'fail', 'not-applicable']);

export class RuleFault extends Error {
  constructor(ruleId) {
    super('rule fault');
    this.ruleId = ruleId;
  }
}

const rank = (severity) => SEVERITIES.indexOf(severity);

const reduceSeverity = (severity) => SEVERITIES[Math.max(0, rank(severity) - 1)];

function normalizeIssue(issue, rule, reduced) {
  const status = issue.status;
  const severity = issue.severity ?? rule.severity;
  const text = issue.text ?? rule.exposure;
  if ((status !== 'fail' && status !== 'warning') || rank(severity) === -1 || typeof text !== 'string') {
    throw new TypeError('invalid issue');
  }
  return reduced
    ? { status: 'warning', severity: reduceSeverity(severity), text }
    : { status, severity, text };
}

function observedValues(rule, response) {
  return rule.fields.flatMap((key) => {
    const field = findField(response, key);
    if (!field) {
      return [];
    }
    const values = field.disposition === 'merged' ? [field.combined] : field.values;
    return rule.fields.length === 1 ? values : values.map((value) => `${field.name}: ${value}`);
  });
}

function buildFinding(rule, outcome) {
  return {
    ruleId: rule.id,
    header: rule.header,
    status: outcome.status,
    severity: outcome.severity,
    observed: outcome.observed,
    exposures: outcome.exposures,
    notes: outcome.notes,
    recommended: rule.recommended,
    remediation: rule.remediation,
    difference: rule.difference ?? null,
    references: rule.references.map(({ label, url }) => ({ label, url }))
  };
}

function evaluateRule(rule, response, context) {
  const applicability = rule.applies(context, response);
  if (applicability.level === 'none') {
    return buildFinding(rule, {
      status: 'not-applicable',
      severity: 'none',
      observed: observedValues(rule, response),
      exposures: [],
      notes: [applicability.reason]
    });
  }
  const reduced = applicability.level === 'reduced';
  const result = rule.evaluate({ field: findField(response, rule.fields[0]), response, context });
  const issues = (result.issues ?? [])
    .map((issue) => normalizeIssue(issue, rule, reduced))
    .sort((a, b) => rank(b.severity) - rank(a.severity));
  const notes = [...(result.notes ?? [])];
  if (reduced && issues.length > 0) {
    notes.unshift(applicability.reason);
  }
  let status = 'pass';
  if (issues.length > 0) {
    status = issues.some((issue) => issue.status === 'fail') ? 'fail' : 'warning';
  }
  return buildFinding(rule, {
    status,
    severity: issues.length > 0 ? issues[0].severity : 'none',
    observed: result.observed ?? observedValues(rule, response),
    exposures: issues.length > 0 ? issues.map((issue) => issue.text) : [...(result.residual ?? [])],
    notes
  });
}

const GROUP = deepFreeze({ fail: 0, warning: 0, pass: 1, 'not-applicable': 2 });

function compareFindings(a, b) {
  return GROUP[a.status] - GROUP[b.status] ||
    rank(b.severity) - rank(a.severity) ||
    STATUSES.indexOf(b.status) - STATUSES.indexOf(a.status);
}

function countStatuses(findings) {
  const counts = { fail: 0, warning: 0, pass: 0, 'not-applicable': 0 };
  for (const finding of findings) {
    counts[finding.status] += 1;
  }
  return counts;
}

export function evaluate(rules, response, context) {
  const findings = rules.map((rule) => {
    try {
      return evaluateRule(rule, response, context);
    } catch {
      throw new RuleFault(rule.id);
    }
  }).sort(compareFindings);
  return deepFreeze({ counts: countStatuses(findings), findings });
}
