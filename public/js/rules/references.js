import { deepFreeze } from '../core/freeze.js';

const SHEETS = 'https://cheatsheetseries.owasp.org/cheatsheets/';
const OSHP = 'https://secure-headers-project.owasp.org/';
const MDN = 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/';
const RFC = 'https://www.rfc-editor.org/rfc/';

export const cheatSheet = deepFreeze({
  label: 'OWASP HTTP Headers Cheat Sheet',
  url: `${SHEETS}HTTP_Headers_Cheat_Sheet.html`
});

export const cspSheet = deepFreeze({
  label: 'OWASP Content Security Policy Cheat Sheet',
  url: `${SHEETS}Content_Security_Policy_Cheat_Sheet.html`
});

export const corsSheet = deepFreeze({
  label: 'OWASP CORS Security Cheat Sheet',
  url: `${SHEETS}CORS_Security_Cheat_Sheet.html`
});

export const sessionSheet = deepFreeze({
  label: 'OWASP Session Management Cheat Sheet',
  url: `${SHEETS}Session_Management_Cheat_Sheet.html`
});

export const secureHeaders = deepFreeze({
  label: 'OWASP Secure Headers Project, response headers',
  url: `${OSHP}response-headers/`
});

export const bestPractices = deepFreeze({
  label: 'OWASP Secure Headers Project, best practices',
  url: `${OSHP}best-practices/`
});

export const mdn = (header) => deepFreeze({ label: `MDN ${header}`, url: `${MDN}${header}` });

export const rfc = (number, section) => deepFreeze({
  label: `RFC ${number} section ${section}`,
  url: `${RFC}rfc${number}.html#section-${section}`
});
