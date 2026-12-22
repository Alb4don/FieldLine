import { deepFreeze } from '../core/freeze.js';

export const PRODUCT = 'Fieldline';

export const STATUS_LABELS = deepFreeze({
  fail: 'FAIL',
  warning: 'WARNING',
  pass: 'PASS',
  'not-applicable': 'NOT APPLICABLE'
});

export const SEVERITY_LABELS = deepFreeze({
  high: 'High severity',
  medium: 'Medium severity',
  low: 'Low severity',
  info: 'Informational',
  none: ''
});

export const NOT_SENT = '(not sent)';

export function contextLine(context) {
  return `Status ${context.statusCode}, ${context.label}${context.mediaType ? ` (${context.mediaType})` : ''}`;
}

export const ignoredLine = (count) =>
  `${count} non-empty line(s) after the first blank line were treated as the body or a second response and were not analyzed.`;
