import type { Buffer } from 'node:buffer';
import { createHash, X509Certificate } from 'node:crypto';
import type { IncomingHttpHeaders, IncomingMessage } from 'node:http';
import * as https from 'node:https';
import { pipeline, Readable } from 'node:stream';
import {
  checkServerIdentity,
  type PeerCertificate,
  type TLSSocket,
} from 'node:tls';
import { createBrotliDecompress, createGunzip } from 'node:zlib';
import {
  type GatewayAttestationHttpResponse,
  requestGatewayAttestation as standardRequest,
} from '../cloud-api/attestation';
import { requireByteLength } from '../utils/common';
import { VerificationError } from '../utils/errors';

type RequestHttpsParams = {
  readonly request: Request;
  readonly capturePeerSpkiFingerprint?: boolean;
  readonly expectedSpkiFingerprints?: readonly Uint8Array[];
};

type VerifyPinnedPeerParams = {
  readonly hostname: string;
  readonly certificate: PeerCertificate;
  readonly expectedSpkiFingerprints: readonly Uint8Array[];
};

export function requestGatewayAttestation(
  request: Request,
  capturePeerSpkiFingerprint: boolean,
): Promise<GatewayAttestationHttpResponse> {
  if (new URL(request.url).protocol !== 'https:')
    return standardRequest(request);
  return requestHttps({ request, capturePeerSpkiFingerprint });
}

/**
 * Create a Fetch-compatible HTTPS transport that requires each TLS peer to
 * present one of the supplied SPKI fingerprints. Pinning checks peer identity;
 * it does not verify attestation or establish trust in that identity by itself.
 *
 * Standard certificate-chain and hostname verification still run first. The
 * transport creates a new native HTTPS request for each call, so it does not
 * require reuse of the connection that returned the attestation.
 */
export function createPinnedTlsFetch(
  spkiFingerprints: string | readonly string[],
): typeof globalThis.fetch {
  const fingerprints =
    typeof spkiFingerprints === 'string'
      ? [spkiFingerprints]
      : spkiFingerprints;
  if (fingerprints.length === 0) {
    throw new VerificationError({ code: 'binding.spki_fingerprint_required' });
  }
  const expectedSpkiFingerprints = fingerprints.map((value) =>
    requireByteLength({ value, byteLength: 32, label: 'spkiFingerprint' }),
  );

  return async (input, init) => {
    const request = new Request(input, init);
    if (new URL(request.url).protocol !== 'https:') {
      throw new TypeError('TLS-pinned fetch requires an HTTPS URL');
    }
    return (await requestHttps({ request, expectedSpkiFingerprints })).response;
  };
}

function requestHttps({
  request,
  capturePeerSpkiFingerprint = false,
  expectedSpkiFingerprints,
}: RequestHttpsParams): Promise<GatewayAttestationHttpResponse> {
  const headers = new Headers(request.headers);
  headers.set('accept-encoding', 'identity');

  return new Promise((resolve, reject) => {
    const nativeRequest = https.request(
      request.url,
      {
        agent: false,
        method: request.method,
        headers: Object.fromEntries(headers),
        rejectUnauthorized: true,
        signal: request.signal,
        ...(expectedSpkiFingerprints === undefined
          ? {}
          : {
              checkServerIdentity: (
                hostname: string,
                certificate: PeerCertificate,
              ) =>
                verifyPinnedPeer({
                  hostname,
                  certificate,
                  expectedSpkiFingerprints,
                }),
            }),
      },
      (incoming) => {
        try {
          resolve(
            gatewayResponse(
              incoming,
              request.method,
              capturePeerSpkiFingerprint,
            ),
          );
        } catch (cause) {
          reject(cause);
        }
      },
    );
    nativeRequest.once('error', reject);
    if (request.body === null) {
      nativeRequest.end();
      return;
    }
    void request.arrayBuffer().then(
      (body) => nativeRequest.end(new Uint8Array(body)),
      (cause: unknown) =>
        nativeRequest.destroy(
          cause instanceof Error
            ? cause
            : new Error('Failed to read the request body'),
        ),
    );
  });
}

function gatewayResponse(
  incoming: IncomingMessage,
  method: string,
  capturePeerSpkiFingerprint: boolean,
): GatewayAttestationHttpResponse {
  const certificate = capturePeerSpkiFingerprint
    ? peerCertificate(incoming.socket as TLSSocket)
    : undefined;
  const peerSpkiFingerprint =
    certificate && spkiFingerprintForCertificate(certificate).toString('hex');
  const headers = responseHeaders(incoming.headers);
  const body =
    method === 'HEAD'
      ? null
      : responseBody(incoming.statusCode, incoming, headers);
  const response = new Response(body, {
    status: incoming.statusCode ?? 500,
    statusText: incoming.statusMessage,
    headers,
  });
  return peerSpkiFingerprint === undefined
    ? { response }
    : { response, peerSpkiFingerprint };
}

function verifyPinnedPeer({
  hostname,
  certificate,
  expectedSpkiFingerprints,
}: VerifyPinnedPeerParams): Error | undefined {
  const identityError = checkServerIdentity(hostname, certificate);
  if (identityError !== undefined) {
    return identityError;
  }
  try {
    const actualSpkiFingerprint = spkiFingerprintForCertificate(
      new X509Certificate(certificate.raw),
    );
    if (
      expectedSpkiFingerprints.some((expected) =>
        actualSpkiFingerprint.equals(expected),
      )
    ) {
      return undefined;
    }
    return new VerificationError({
      code: 'binding.spki_fingerprint_mismatch',
    });
  } catch (cause) {
    return cause instanceof Error
      ? cause
      : new Error('Failed to read the TLS peer certificate');
  }
}

function spkiFingerprintForCertificate(certificate: X509Certificate): Buffer {
  return createHash('sha256')
    .update(
      certificate.publicKey.export({
        type: 'spki',
        format: 'der',
      }),
    )
    .digest();
}

function responseBody(
  statusCode: number | undefined,
  incoming: Readable,
  headers: Headers,
): ReadableStream<Uint8Array> | null {
  if (statusCode === 204 || statusCode === 205 || statusCode === 304) {
    return null;
  }
  const encoding = headers.get('content-encoding')?.trim().toLowerCase();
  const decoder =
    encoding === 'gzip'
      ? createGunzip()
      : encoding === 'br'
        ? createBrotliDecompress()
        : undefined;
  if (decoder === undefined)
    return Readable.toWeb(incoming) as ReadableStream<Uint8Array>;
  headers.delete('content-encoding');
  headers.delete('content-length');
  // Readable.toWeb delivers pipeline errors through the response body.
  return Readable.toWeb(
    pipeline(incoming, decoder, () => {}),
  ) as ReadableStream<Uint8Array>;
}

function responseHeaders(headers: IncomingHttpHeaders): Headers {
  const result = new Headers();
  for (const [name, value] of Object.entries(headers)) {
    if (value === undefined) {
      continue;
    }
    if (Array.isArray(value)) {
      for (const item of value) {
        result.append(name, item);
      }
      continue;
    }
    result.set(name, value);
  }
  return result;
}

function peerCertificate(socket: TLSSocket): X509Certificate | undefined {
  const certificate = socket.getPeerX509Certificate();
  if (certificate !== undefined) {
    return certificate;
  }

  const peer = socket.getPeerCertificate(true);
  return peer.raw === undefined ? undefined : new X509Certificate(peer.raw);
}
