// The encrypted request owns these headers. Never forward them to the OHTTP relay.
export const E2EE_HEADER_NAMES = [
  'x-key-mode',
  'x-signing-algo',
  'x-client-pub-key',
  'x-model-pub-key',
  'x-encryption-version',
  'x-encrypt-all-fields',
];

export function removeE2eeHeaders(headers: Headers) {
  for (const name of E2EE_HEADER_NAMES) headers.delete(name);
}

export function mediaTypeEssence(contentType: string | null) {
  return contentType?.split(';', 1)[0].trim().toLowerCase() ?? '';
}

export function isJsonContentType(contentType: string | null) {
  return mediaTypeEssence(contentType) === 'application/json';
}

export function isServerSentEventResponse(response: Response) {
  return (
    mediaTypeEssence(response.headers.get('content-type')) ===
    'text/event-stream'
  );
}

function clearBodyMetadata(headers: Headers) {
  for (const name of [
    'content-length',
    'content-encoding',
    'content-md5',
    'digest',
    'content-digest',
    'repr-digest',
  ])
    headers.delete(name);
}

export function removeTransformedBodyHeaders(headers: Headers) {
  clearBodyMetadata(headers);
  headers.delete('etag');
  headers.delete('last-modified');
}

export function setJsonBodyHeaders(headers: Headers) {
  clearBodyMetadata(headers);
  headers.delete('transfer-encoding');
  headers.delete('trailer');
  headers.set('content-type', 'application/json');
}
