import { always } from './applicability.js';
import { cheatSheet, mdn, rfc, secureHeaders } from './references.js';

const evaluateDeprecated = (keys) => ({ response }) =>
  response.fields.some((field) => keys.includes(field.key))
    ? { issues: [{ status: 'warning' }] }
    : { residual: ['The header is absent, as recommended.'] };

const deprecatedRule = (header, fields, details) => ({
  id: header.toLowerCase(),
  header,
  fields,
  applies: always,
  evaluate: evaluateDeprecated(fields),
  severity: 'low',
  recommended: 'Remove the header',
  ...details
});

export const deprecatedRules = [
  deprecatedRule('Expect-CT', ['expect-ct'], {
    exposure: 'The header is deprecated and adds no protection. Browsers already require Certificate Transparency, so relying on this header gives false assurance.',
    remediation: 'Remove it. Monitor Certificate Transparency logs for your domains instead.',
    references: [cheatSheet, secureHeaders, mdn('Expect-CT'), rfc(9163, '2.1')]
  }),
  deprecatedRule('Public-Key-Pins', ['public-key-pins', 'public-key-pins-report-only'], {
    exposure: 'Key pinning is unsupported in modern browsers and adds no protection. In old clients, a lost or hostile pin can lock users out of the site.',
    remediation: 'Remove both the enforcing and the report-only form. Rely on Certificate Transparency and CAA records.',
    references: [cheatSheet, secureHeaders, rfc(7469, '2.1')]
  })
];
