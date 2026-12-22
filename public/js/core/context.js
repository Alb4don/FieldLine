import { deepFreeze } from './freeze.js';
import { findField } from './parser.js';
import { parseMediaType } from '../syntax/media-type.js';

const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);
const BODYLESS_CODES = new Set([204, 205, 304]);
const DOCUMENT_TYPES = new Set(['text/html', 'application/xhtml+xml']);
const XML_TYPES = new Set(['text/xml', 'application/xml']);
const DATA_TYPES = new Set([
  'application/cbor',
  'application/grpc',
  'application/json',
  'application/protobuf',
  'application/x-ndjson',
  'application/x-protobuf',
  'text/event-stream'
]);

const LABELS = deepFreeze({
  redirect: 'Redirect',
  bodyless: 'Response without content',
  document: 'HTML document',
  xml: 'XML or SVG content',
  data: 'API or data response',
  subresource: 'Static or non-document resource',
  unknown: 'Undeclared content type'
});

function kindOfType(essence) {
  if (essence === null) {
    return 'unknown';
  }
  if (DOCUMENT_TYPES.has(essence)) {
    return 'document';
  }
  if (DATA_TYPES.has(essence) || essence.endsWith('+json') || essence.startsWith('application/grpc+')) {
    return 'data';
  }
  if (XML_TYPES.has(essence) || essence.endsWith('+xml')) {
    return 'xml';
  }
  return 'subresource';
}

export function deriveContext(response) {
  const { code } = response.status;
  const typeField = findField(response, 'content-type');
  const mediaType = typeField ? parseMediaType(typeField.values[typeField.values.length - 1]) : null;
  const essence = mediaType ? mediaType.essence : null;
  let kind = kindOfType(essence);
  if (code < 200 || BODYLESS_CODES.has(code)) {
    kind = 'bodyless';
  } else if (REDIRECT_CODES.has(code) && findField(response, 'location')) {
    kind = 'redirect';
  }
  return deepFreeze({
    statusCode: code,
    kind,
    label: LABELS[kind],
    mediaType: essence,
    setsCookies: findField(response, 'set-cookie') !== null
  });
}
