import { Buffer } from 'node:buffer';
import * as typeSafeSdk from '@typesafe-ai/sdk';
import nacl from 'tweetnacl';
import type { SystemOneRequest } from '../src';
import {
  createSignatureFetch,
  createTestGateway,
  fixtureId,
  jsonResponse,
  keyHex,
  keyPair,
  model,
} from './inference-client-fixtures';

export const decisionRequest = {
  model,
  state: { message: 'Charged twice — please help 🌎' },
  questions: {
    billing: {
      type: 'noul' as const,
      instructions: 'Is this about billing?',
    },
    team: {
      type: 'choice' as const,
      instructions: { task: 'Choose the team that should handle this.' },
      criteria: { billing: null, support: 'Other issues' },
    },
    urgency: {
      type: 'score' as const,
      instructions: ['Rate the urgency.', { context: 'Customer support' }],
      criteria: ['Low', 'High'],
    },
  },
} satisfies SystemOneRequest;
export const decisionResponse = {
  id: 'decision-receipt',
  model,
  answers: {
    billing: { type: 'noul', noul: 0.98 },
    team: {
      type: 'choice',
      choice: 'billing',
      confidence: 0.9,
      probabilities: { billing: 0.9, support: 0.1 },
    },
    urgency: {
      type: 'score',
      score: 0.6,
      confidence: 0.7,
      probabilities: { '0': 0.4, '1': 0.6 },
      legend: { '0': 'Low', '1': 'High' },
    },
  },
  usage: { input_tokens: 12, output_tokens: 3 },
  future_field: 'preserved',
};

type DecisionGatewayParams = {
  tee?: boolean;
  secondSigner?: boolean;
  tamper?: boolean;
  missingId?: boolean;
  encoding?: string;
  decisionId?: string;
  malformed?: boolean;
  status?: number;
  failSignatureOnce?: boolean;
  unavailableSignatureOnce?: boolean;
  omitBodyId?: boolean;
  unknownSigner?: boolean;
  includeModelPublicKey?: boolean;
  response?: Record<string, unknown> | string;
};

export function decisionGateway({
  tee = false,
  secondSigner = false,
  tamper = false,
  missingId = false,
  encoding,
  decisionId = 'decision-receipt',
  malformed = false,
  status = 200,
  failSignatureOnce = false,
  unavailableSignatureOnce = false,
  omitBodyId = false,
  unknownSigner = false,
  includeModelPublicKey = true,
  response = decisionResponse,
}: DecisionGatewayParams = {}) {
  const gateway = createTestGateway({
    providerType: tee ? 'vllm' : 'external',
    attestationSupported: tee,
    includeModelPublicKey,
    includeSecondModelAttestation: secondSigner,
  });
  const chatFetch = createSignatureFetch(gateway);
  const requests: Request[] = [];
  const signaturePaths: string[] = [];
  const receipts = new Map<string, Record<string, string>>();
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    if (url.pathname === '/v1/systemone') {
      gateway.expectRequestHeader(request);
      requests.push(request.clone());
      const id = fixtureId(decisionId, requests.length);
      const requestBytes = new Uint8Array(await request.arrayBuffer());
      const responseText =
        typeof response === 'string'
          ? response
          : `${JSON.stringify({ ...response, ...(omitBodyId ? { id: undefined } : {}) }, null, 2)}\n`;
      const responseBytes = new TextEncoder().encode(responseText);
      let receipt = tee
        ? gateway.createProviderSignature(requestBytes, responseBytes)
        : gateway.createGatewaySignature(requestBytes, responseBytes);
      if (secondSigner || unknownSigner) {
        receipt = {
          ...receipt,
          signing_address: keyHex(keyPair(3).publicKey),
          signature: keyHex(
            nacl.sign.detached(Buffer.from(receipt.text), keyPair(3).secretKey),
          ),
        };
      }
      receipts.set(id, receipt);
      return new Response(
        malformed
          ? '{}'
          : tamper
            ? responseText.replace('0.98', '0.01')
            : responseText,
        {
          status,
          headers: {
            'content-type': 'application/json',
            ...(encoding ? { 'content-encoding': encoding } : {}),
            ...(missingId ? {} : { 'x-generation-id': id }),
          },
        },
      );
    }
    const receipt = receipts.get(
      decodeURIComponent(url.pathname.slice('/v1/signature/'.length)),
    );
    if (url.pathname.startsWith('/v1/signature/') && receipt !== undefined) {
      gateway.expectRequestHeader(request);
      expect(url.searchParams.get('signing_algo')).toBe('ed25519');
      signaturePaths.push(url.pathname);
      if (failSignatureOnce && signaturePaths.length === 1)
        return new Response('', { status: 404 });
      if (unavailableSignatureOnce && signaturePaths.length === 1)
        return jsonResponse({
          error_code: 'not_found',
          message: 'Receipt not yet available',
        });
      return jsonResponse(receipt);
    }
    return chatFetch(request);
  };
  return { gateway, fetch, requests, signaturePaths };
}

export function officialClient(client: { fetch: typeof globalThis.fetch }) {
  return new typeSafeSdk.TypeSafeClient({
    apiKey: 'external-key',
    baseURL: 'https://gateway.test',
    fetch: client.fetch,
    compression: false,
    retry: { maxRetries: 0 },
    timeout: 60_000,
  });
}

export const officialRequest = {
  model,
  state: { message: 'Charged twice — please help 🌎' },
  questions: {
    billing: typeSafeSdk.noul('Is this about billing?'),
    team: typeSafeSdk.choice('Choose a team.', {
      billing: null,
      support: 'Other issues',
    }),
    urgency: typeSafeSdk.score('Rate the urgency.', ['Low', 'High']),
  },
};

export const imagePart = {
  type: 'image_url',
  image_url: { url: 'data:image/png;base64,ZmFrZS1pbWFnZQ==' },
};
export const imageRequest = {
  model,
  state: { canvas: imagePart },
  questions: {
    region: {
      type: 'box' as const,
      instructions: ['Locate the rectangle', imagePart],
    },
    present: {
      type: 'noul' as const,
      instructions: 'Does the canvas match?',
      criteria: { true: imagePart },
    },
  },
};
export const boxBounds = { top: 0.31, bottom: 0.69, left: 0.25, right: 0.75 };
