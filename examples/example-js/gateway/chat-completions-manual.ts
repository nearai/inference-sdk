import {
  createPinnedTlsFetch,
  type E2eeModelKey,
  fetchCompletionSignature,
  fetchGatewayAttestation,
  fetchModelAttestations,
  findModelAttestationsForSignature,
  prepareE2eeChatRequest,
  type SigningAlgo,
  type VerifiedGatewayAttestation,
  type VerifiedModelAttestation,
  verifyGatewayAttestation,
  verifyGatewayResponse,
  verifyGoldenMeasurements,
  verifyModelAttestation,
  verifyModelResponse,
} from '@nearai/inference-sdk';
import { readChatOutput } from '../utils/chat-output.ts';
import { signingAlgorithm } from '../utils/transport-options.ts';

// This example composes the SDK's standalone APIs: verify attestations, encrypt
// and send Chat requests, decrypt responses, then verify their signatures.
const API_KEY = process.env.NEARAI_API_KEY;
const BASE_URL = `${(
  process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/'
).replace(/\/+$/, '')}/`;
const MODEL =
  process.env.NEARAI_MODEL ?? 'deepseek-ai/DeepSeek-V4.1-Flash-1017';

async function main(): Promise<void> {
  if (!API_KEY) {
    throw new Error('NEARAI_API_KEY is required');
  }

  const signingAlgo = signingAlgorithm();
  // Node captures the Gateway TLS peer's SPKI and generates a fresh nonce.
  // Verify both bindings before using the Gateway for authenticated requests.
  const report = await fetchGatewayAttestation({
    baseUrl: BASE_URL,
    signingAlgo,
  });
  const gateway = await verifyGatewayAttestation(report);
  if (gateway.tlsBinding.kind !== 'attested') {
    throw new Error('Expected TLS-bound Gateway evidence');
  }
  console.log('Gateway attestation verified.');

  // Pin model, Chat, and signature requests to the verified Gateway key.
  const connection = {
    apiKey: API_KEY,
    baseUrl: BASE_URL,
    fetch: createPinnedTlsFetch(gateway.tlsBinding.spkiFingerprint),
  };
  const modelAttestations = await fetchAndVerifyModelAttestations(
    connection,
    signingAlgo,
  );

  await verifyGoldenMeasurements({ gateway, models: modelAttestations });
  console.log('Golden measurements verified.');

  // Encryption needs only the verified public key and its algorithm. Keep the
  // full model verification result separately for the response signature check.
  const selectedModelAttestation = findModelAttestationForEncryption(
    modelAttestations,
    signingAlgo,
  );
  const modelKey: E2eeModelKey = {
    signingAlgo: selectedModelAttestation.signer.signingAlgo,
    publicKey: selectedModelAttestation.signingPublicKey,
  };

  // Display JSON only after verification. Print SSE as it arrives and verify at EOF.
  for (const stream of [false, true]) {
    const completion = await sendCompletion({ connection, stream, modelKey });
    await verifyCompletionResponse({
      connection,
      completion,
      signingAlgo,
      gateway,
      modelAttestations,
      selectedModelAttestation,
    });
  }
}

async function fetchAndVerifyModelAttestations(
  connection: GatewayConnection,
  signingAlgo: SigningAlgo,
): Promise<readonly VerifiedModelAttestation[]> {
  // The Gateway returns model reports bound to the signer and nonce.
  const fetched = await fetchModelAttestations({
    ...connection,
    model: MODEL,
    signingAlgo,
  });
  if (fetched.attestations.length === 0) {
    throw new Error('Gateway returned no model attestations');
  }

  // All reports share the fetch helper's nonce. Verify each report's quote,
  // measurements, signing key, and GPU evidence when present before choosing a key.
  const verified = await Promise.all(
    fetched.attestations.map((attestation) =>
      verifyModelAttestation({
        attestation,
        clientBinding: fetched.clientBinding,
      }),
    ),
  );
  console.log(`Verified ${verified.length} model attestations.`);
  return verified;
}

function findModelAttestationForEncryption(
  attestations: readonly VerifiedModelAttestation[],
  signingAlgo: SigningAlgo,
): ModelAttestationWithPublicKey {
  // Choose an encryption recipient before Chat; there is no response signature
  // to select by yet. The E2EE helper also uses this key in the model-routing header.
  const attestation = attestations.find(
    (candidate): candidate is ModelAttestationWithPublicKey =>
      candidate.signer.signingAlgo === signingAlgo &&
      !!candidate.signingPublicKey,
  );
  if (attestation === undefined) {
    throw new Error('No verified model public key is available for E2EE');
  }
  return attestation;
}

async function sendCompletion({
  connection,
  stream,
  modelKey,
}: SendCompletionParams): Promise<Completion> {
  const request = new Request(new URL('chat/completions', connection.baseUrl), {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${connection.apiKey}`,
      'Content-Type': 'application/json',
      'Accept-Encoding': 'identity',
    },
    body: JSON.stringify({
      model: MODEL,
      messages: [{ role: 'user', content: 'Reply with the word ok.' }],
      stream,
      max_completion_tokens: 1024,
    }),
  });
  // E2EE v4 encrypts the full JSON payload with the verified model key.
  // Each request gets a fresh response key pair held by decryptResponse.
  const prepared = await prepareE2eeChatRequest({
    request,
    modelKey,
  });

  // The signature covers the encrypted request/response bodies, not the plaintext
  // shown to the user. Save the exact outgoing bytes without reserializing them.
  const requestBytes = await prepared.request.clone().arrayBuffer();
  const requestBody = new Uint8Array(requestBytes);
  const response = await connection.fetch(prepared.request);
  if (response.status !== 200) {
    throw new Error(`Chat request failed (${response.status})`);
  }
  // Keep an encrypted copy for verification; decrypt the other branch for display.
  // Consume both branches before verifying and displaying the output.
  const encryptedResponse = response.clone();
  const decryptedResponse = await prepared.decryptResponse(response);
  const [responseBytes, output] = await Promise.all([
    encryptedResponse.arrayBuffer(),
    readChatOutput(decryptedResponse, stream),
  ]);

  return {
    id: output.id,
    requestBody,
    responseBody: new Uint8Array(responseBytes),
    text: output.text,
  };
}

async function verifyCompletionResponse({
  connection,
  completion,
  signingAlgo,
  gateway,
  modelAttestations,
  selectedModelAttestation,
}: VerifyCompletionResponseParams): Promise<void> {
  // Retrieve the signature after the full response has been received. The ID is
  // only used for lookup; verification binds the saved bytes to an attested signer.
  const signature = await fetchCompletionSignature({
    ...connection,
    completionId: completion.id,
    signingAlgo,
  });

  if (signature.kind === 'provider_tee') {
    // Match the signature to the model selected for encryption, not another report.
    verifyModelResponse({
      requestBody: completion.requestBody,
      responseBody: completion.responseBody,
      signature,
      attestation: selectedModelAttestation,
    });
    const matchingAttestations = findModelAttestationsForSignature({
      attestations: modelAttestations,
      signature,
    });
    console.log(
      `Verified model response signature (${matchingAttestations.length} matching reports).`,
    );
  } else {
    // A Gateway signature authenticates the final bytes returned by the Gateway.
    // It does not prove model execution, even though model attestation passed above.
    verifyGatewayResponse({
      requestBody: completion.requestBody,
      responseBody: completion.responseBody,
      signature,
      attestation: gateway,
    });
    console.log('Verified Gateway response signature.');
  }
  if (completion.text !== undefined) console.log(completion.text);
}

type Completion = {
  readonly id: string;
  // Exact encrypted HTTP body bytes retained for response signature verification.
  readonly requestBody: Uint8Array;
  readonly responseBody: Uint8Array;
  readonly text?: string;
};

type GatewayConnection = {
  apiKey: string;
  baseUrl: string;
  fetch: typeof globalThis.fetch;
};

type SendCompletionParams = {
  readonly stream: boolean;
  readonly connection: GatewayConnection;
  readonly modelKey: E2eeModelKey;
};

type VerifyCompletionResponseParams = {
  readonly connection: GatewayConnection;
  readonly completion: Completion;
  readonly signingAlgo: SigningAlgo;
  readonly gateway: VerifiedGatewayAttestation;
  readonly modelAttestations: readonly VerifiedModelAttestation[];
  readonly selectedModelAttestation: VerifiedModelAttestation;
};

type ModelAttestationWithPublicKey = VerifiedModelAttestation & {
  readonly signingPublicKey: string;
};

await main();
