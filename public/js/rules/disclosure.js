import { isDigit } from '../core/chars.js';
import { findField } from '../core/parser.js';
import { always } from './applicability.js';
import { warning } from './issue.js';
import { bestPractices, cheatSheet, mdn, rfc } from './references.js';

const NOTE = 'Removing the header hides the detail but does not fix a vulnerable component. Other fingerprinting methods remain.';

const OTHER_NAMES = [
  '$wsep', 'Host-Header', 'K-Proxy-Request', 'Liferay-Portal', 'OracleCommerceCloud-Version', 'Pega-Host',
  'Powered-By', 'Product', 'SourceMap', 'TeamCity-Node-Id', 'X-Atmosphere-error', 'X-Atmosphere-first-request',
  'X-Atmosphere-tracking-id', 'X-B3-ParentSpanId', 'X-B3-Sampled', 'X-B3-SpanId', 'X-B3-TraceId', 'X-BEServer',
  'X-Backside-Transport', 'X-CF-Powered-By', 'X-CMS', 'X-CalculatedBETarget', 'X-Cocoon-Version',
  'X-Content-Encoded-By', 'X-Datadog-Origin', 'X-Datadog-Parent-Id', 'X-Datadog-Sampling-Priority',
  'X-Datadog-Tags', 'X-Datadog-Trace-Id', 'X-DiagInfo', 'X-Envoy-Attempt-Count', 'X-Envoy-External-Address',
  'X-Envoy-Internal', 'X-Envoy-Original-Dst-Host', 'X-Envoy-Upstream-Service-Time', 'X-FEServer', 'X-Framework',
  'X-Generated-By', 'X-Gitlab-Meta', 'X-Jitsi-Release', 'X-Joomla-Version', 'X-Kong-Admin-Latency',
  'X-Kong-Client-Latency', 'X-Kong-Proxy-Latency', 'X-Kong-Request-Id', 'X-Kong-Response-Latency',
  'X-Kong-Third-Party-Latency', 'X-Kong-Total-Latency', 'X-Kong-Upstream-Latency', 'X-Kong-Upstream-Status',
  'X-Kubernetes-PF-FlowSchema-UI', 'X-Kubernetes-PF-PriorityLevel-UID', 'X-LiteSpeed-Cache', 'X-LiteSpeed-Purge',
  'X-LiteSpeed-Tag', 'X-LiteSpeed-Vary', 'X-Litespeed-Cache-Control', 'X-Mod-Pagespeed', 'X-Nextjs-Cache',
  'X-Nextjs-Matched-Path', 'X-Nextjs-Page', 'X-Nextjs-Redirect', 'X-OWA-Version', 'X-Old-Content-Length',
  'X-OneAgent-JS-Injection', 'X-Page-Speed', 'X-Php-Version', 'X-Powered-By-Plesk', 'X-Powered-CMS',
  'X-Redirect-By', 'X-Server-Powered-By', 'X-SourceFiles', 'X-SourceMap', 'X-Turbo-Charged-By', 'X-Tyk-Trace-Id',
  'X-Umbraco-Version', 'X-Varnish-Backend', 'X-Varnish-Server', 'X-Woodpecker-Version', 'X-dtAgentId',
  'X-dtHealthCheck', 'X-dtInjectedServlet', 'X-ruxit-JS-Agent'
];

const OTHER_FIELDS = OTHER_NAMES.map((name) => name.toLowerCase());

const hasDigit = (text) => [...text].some(isDigit);

const CLEAN = { residual: ['Not disclosed here. Error pages, file paths and behaviour can still identify the software.'] };

function evaluateServer({ field }) {
  if (!field || field.values.every((value) => value === '' || value.toLowerCase() === 'webserver')) {
    return CLEAN;
  }
  return field.values.some(hasDigit)
    ? { issues: [{ status: 'warning' }], notes: [NOTE] }
    : { issues: [warning('info', 'The product name is disclosed without a version, which narrows the search for known flaws only slightly.')], notes: [NOTE] };
}

const evaluatePresence = ({ field }) =>
  field ? { issues: [{ status: 'warning' }], notes: [NOTE] } : CLEAN;

function evaluateOthers({ response }) {
  const found = OTHER_FIELDS.map((key) => findField(response, key)).filter((field) => field !== null);
  return found.length === 0 ? CLEAN : {
    issues: found.map((field) => warning('low', `${field.name} reveals infrastructure, tracing or build details that help an attacker map the system.`)),
    notes: [NOTE]
  };
}

const presenceRule = (header, exposure, remediation, references) => ({
  id: header.toLowerCase(),
  header,
  fields: [header.toLowerCase()],
  applies: always,
  evaluate: evaluatePresence,
  severity: 'low',
  exposure,
  recommended: 'Remove the header',
  remediation,
  references
});

export const disclosureRules = [
  {
    id: 'server',
    header: 'Server',
    fields: ['server'],
    applies: always,
    evaluate: evaluateServer,
    severity: 'low',
    exposure: 'The value includes version or build details, so an attacker can look up known vulnerabilities for that release.',
    recommended: 'Remove the header, or send a non-informative value such as webserver',
    remediation: 'Suppress version details in the server configuration (server_tokens off in Nginx, ServerTokens Prod in Apache).',
    difference: 'The cheat sheet accepts removal or a non-informative value. The Secure Headers Project lists the header for removal. Both are accepted.',
    references: [cheatSheet, bestPractices, mdn('Server'), rfc(9110, '10.2.4')]
  },
  presenceRule('X-Powered-By', 'The application framework or runtime is named, which lets an attacker select matching exploits.', 'Turn the header off in the framework, or strip it at the proxy.', [cheatSheet, bestPractices]),
  presenceRule('X-AspNet-Version', 'The exact ASP.NET runtime version is disclosed.', 'Set enableVersionHeader="false" on httpRuntime in web.config.', [cheatSheet, bestPractices]),
  presenceRule('X-AspNetMvc-Version', 'The ASP.NET MVC version is disclosed.', 'Set MvcHandler.DisableMvcResponseHeader = true in Global.asax.', [cheatSheet, bestPractices]),
  presenceRule('X-Generator', 'The CMS or site generator is disclosed, often with its version.', 'Turn the header off in the CMS, or strip it at the proxy.', [bestPractices]),
  {
    id: 'other-disclosure',
    header: 'Other information-disclosure headers',
    fields: OTHER_FIELDS,
    applies: always,
    evaluate: evaluateOthers,
    severity: 'low',
    exposure: 'Infrastructure, tracing or build details are disclosed.',
    recommended: 'Remove these headers at the edge',
    remediation: 'Strip internal headers at the reverse proxy before the response leaves the network.',
    references: [bestPractices]
  }
];
