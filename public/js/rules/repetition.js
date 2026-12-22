import { always } from './applicability.js';
import { warning } from './issue.js';
import { rfc } from './references.js';

const describe = (field) => `${field.name}: ${field.values.join(' | ')}`;

function evaluateRepetition({ response }) {
  const conflicting = response.fields.filter((field) => field.disposition === 'conflicting');
  const repeated = response.fields.filter((field) => field.disposition === 'repeated');
  return {
    observed: [...conflicting, ...repeated].map(describe),
    issues: [
      ...conflicting.map((field) => ({ status: 'fail', severity: 'medium', text: `${field.name} is sent with different values but allows only one. Clients, proxies and filters may each act on a different value.` })),
      ...repeated.map((field) => warning('low', `${field.name} is sent more than once with the same value. Some browsers join the copies and then reject the result.`))
    ],
    residual: ['List-based headers sent several times were merged. Set-Cookie lines were kept separate.']
  };
}

export const repetitionRules = [
  {
    id: 'repeated-headers',
    header: 'Repeated single-value headers',
    fields: [],
    applies: always,
    evaluate: evaluateRepetition,
    severity: 'medium',
    exposure: 'Single-value headers are sent more than once.',
    recommended: 'Send each single-value header once',
    remediation: 'Set each header in one layer only: the application, the web server or the proxy.',
    references: [rfc(9110, '5.3')]
  }
];
