import { deepFreeze } from '../core/freeze.js';

const FULL = deepFreeze({ level: 'full', reason: '' });

const reduced = (reason) => deepFreeze({ level: 'reduced', reason });

const none = (reason) => deepFreeze({ level: 'none', reason });

const NOT_RENDERED = deepFreeze({
  redirect: none('Not applicable to a redirect: the browser follows Location and does not render this response.'),
  bodyless: none('Not applicable: this status code carries no content to render.'),
  data: none('Not applicable to an API or data response: it is not rendered as a document.'),
  subresource: none('Not applicable: this media type is not rendered as an HTML document.')
});

const XML_REDUCED = reduced('Downgraded: XML and SVG can run script only when opened directly as a document.');

export const always = () => FULL;

export const inDocuments = (context) =>
  NOT_RENDERED[context.kind] ?? (context.kind === 'xml' ? XML_REDUCED : FULL);

export const withContent = (context) =>
  context.kind === 'redirect' || context.kind === 'bodyless' ? NOT_RENDERED[context.kind] : FULL;

export const onRedirectReduced = (reason) => (context) =>
  context.kind === 'redirect' ? reduced(reason) : FULL;

export const whenPresent = (key, reason) => (context, response) =>
  response.fields.some((field) => field.key === key) ? FULL : none(reason);

export const notApplicable = none;
