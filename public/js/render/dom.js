import { contextLine, ignoredLine, NOT_SENT, SEVERITY_LABELS, STATUS_LABELS } from './labels.js';

function element(document, tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  for (const child of children) {
    if (typeof child === 'string') {
      const text = document.createElement('span');
      text.textContent = child;
      node.append(text);
    } else {
      node.append(child);
    }
  }
  return node;
}

function row(document, label, content) {
  const term = document.createElement('dt');
  term.textContent = label;
  return element(document, 'div', 'row', term, element(document, 'dd', '', ...content));
}

function lines(document, tag, items) {
  return items.map((item) => {
    const node = document.createElement(tag);
    node.textContent = item;
    return node;
  });
}

function bulleted(document, items) {
  return items.length === 1
    ? lines(document, 'p', items)
    : [element(document, 'ul', '', ...lines(document, 'li', items))];
}

function referenceLinks(document, references) {
  return [element(document, 'ul', '', ...references.map(({ label, url }) => {
    const link = document.createElement('a');
    link.href = url;
    link.rel = 'noopener noreferrer';
    link.target = '_blank';
    link.textContent = label;
    return element(document, 'li', '', link);
  }))];
}

function renderFinding(document, finding) {
  const title = document.createElement('h3');
  title.textContent = finding.header;
  const status = document.createElement('span');
  status.className = `status status-${finding.status}`;
  status.textContent = STATUS_LABELS[finding.status];
  const severity = document.createElement('span');
  severity.className = 'severity';
  severity.textContent = SEVERITY_LABELS[finding.severity];
  const observed = finding.observed.length > 0 ? finding.observed : [NOT_SENT];
  const rows = [row(document, 'Observed', lines(document, 'code', observed))];
  if (finding.exposures.length > 0) {
    rows.push(row(document, 'Leaves open', bulleted(document, finding.exposures)));
  }
  if (finding.notes.length > 0) {
    rows.push(row(document, 'Notes', bulleted(document, finding.notes)));
  }
  rows.push(row(document, 'Recommended', lines(document, 'code', [finding.recommended])));
  rows.push(row(document, 'How to fix', lines(document, 'p', [finding.remediation])));
  if (finding.difference) {
    rows.push(row(document, 'OWASP sources', lines(document, 'p', [finding.difference])));
  }
  rows.push(row(document, 'References', referenceLinks(document, finding.references)));
  const section = element(document, 'section', 'finding',
    element(document, 'div', 'finding-head', status, title, severity),
    element(document, 'dl', '', ...rows));
  section.dataset.rule = finding.ruleId;
  section.dataset.status = finding.status;
  return section;
}

export function renderReport(document, report) {
  const fragment = document.createDocumentFragment();
  const context = document.createElement('p');
  context.className = 'context';
  context.textContent = contextLine(report.context);
  fragment.append(context);
  if (report.ignoredLines > 0) {
    const ignored = document.createElement('p');
    ignored.className = 'context';
    ignored.textContent = ignoredLine(report.ignoredLines);
    fragment.append(ignored);
  }
  fragment.append(...report.findings.map((finding) => renderFinding(document, finding)));
  return fragment;
}
