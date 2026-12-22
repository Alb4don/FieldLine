import { contextLine, ignoredLine, NOT_SENT, PRODUCT, SEVERITY_LABELS, STATUS_LABELS } from './labels.js';

const list = (label, items) =>
  items.length === 0 ? [] : [`  ${label}:`, ...items.map((item) => `    - ${item}`)];

function renderFinding(finding) {
  const severity = SEVERITY_LABELS[finding.severity];
  return [
    `[${STATUS_LABELS[finding.status]}] ${finding.header}${severity ? ` (${severity})` : ''}`,
    ...list('Observed', finding.observed.length > 0 ? finding.observed : [NOT_SENT]),
    ...list('Leaves open', finding.exposures),
    ...list('Notes', finding.notes),
    `  Recommended: ${finding.recommended}`,
    `  How to fix: ${finding.remediation}`,
    ...(finding.difference ? [`  OWASP sources: ${finding.difference}`] : []),
    ...list('References', finding.references.map(({ label, url }) => `${label} <${url}>`)),
    ''
  ];
}

export function renderText(report) {
  const { counts } = report;
  return [
    `${PRODUCT} response header report`,
    contextLine(report.context),
    `Fail: ${counts.fail}  Warning: ${counts.warning}  Pass: ${counts.pass}  Not applicable: ${counts['not-applicable']}`,
    ...(report.ignoredLines > 0 ? [ignoredLine(report.ignoredLines)] : []),
    '',
    ...report.findings.flatMap(renderFinding)
  ].join('\n');
}
