import { Buffer } from 'node:buffer';
import {
  AttestationClient,
  type CpuVerificationMaterials,
  type GpuVerificationMaterials,
  verifyModelAttestationLocal,
} from '@nearai/inference-sdk/node';
import dcap from '@phala/dcap-qvl';

const BASE_URL = process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/';
const MODEL = process.env.NEARAI_MODEL ?? 'z-ai/glm-5.3-flash';

const http: typeof fetch = (url, init) => {
  const timeout = AbortSignal.timeout(45_000);
  const signal = init?.signal
    ? AbortSignal.any([init.signal, timeout])
    : timeout;
  return fetch(url, { ...init, signal, redirect: 'error' });
};

async function main(): Promise<void> {
  const client = new AttestationClient({ baseUrl: BASE_URL, fetch: http });
  const { attestations, clientBinding } = await client.fetchModelAttestations({
    model: MODEL,
    signingAlgo: 'ed25519',
  });
  if (attestations.length === 0)
    throw new Error(`No attestation returned for ${MODEL}`);

  for (const attestation of attestations) {
    const [cpu, gpu, composeManager] = await Promise.all([
      intelMaterials(attestation.intelQuote),
      attestation.nvidiaPayload === undefined
        ? undefined
        : nvidiaMaterials(attestation.nvidiaPayload),
      attestation.composeManagerAttestation === undefined
        ? undefined
        : intelMaterials(attestation.composeManagerAttestation.intelQuote),
    ]);
    const verified = await verifyModelAttestationLocal({
      attestation,
      clientBinding,
      materials: { cpu, gpu, composeManager },
    });
    console.log({
      model: MODEL,
      tcb: verified.tcbStatus,
      gpu: verified.gpuEvidence,
      composeManagerVerified: verified.deployment.composeManager !== undefined,
    });
  }
}

async function request(url: string, init?: RequestInit) {
  const response = await http(url, init);
  if (!response.ok)
    throw new Error(`${response.status} ${new URL(url).pathname}`);
  return response;
}

async function pcs(url: string) {
  const response = await request(url);
  return {
    body: new Uint8Array(await response.arrayBuffer()),
    headers: Object.fromEntries(response.headers),
  };
}

// This example uses TDX quotes with an embedded PCK certificate chain.
async function intelMaterials(
  hexQuote: string,
): Promise<CpuVerificationMaterials> {
  const quote = dcap.Quote.parse(
    Buffer.from(hexQuote.replace(/^0x/i, ''), 'hex'),
  );
  const fmspc = dcap.intel.getFmspc(quote).toString('hex');
  const ca = dcap.intel.getCa(quote);
  const base = 'https://api.trustedservices.intel.com';
  const [pckCrl, tcbInfo, qeIdentity, root] = await Promise.all([
    pcs(`${base}/sgx/certification/v4/pckcrl?ca=${ca}&encoding=der`),
    pcs(`${base}/tdx/certification/v4/tcb?fmspc=${fmspc}`),
    pcs(`${base}/tdx/certification/v4/qe/identity?update=standard`),
    request(
      'https://certificates.trustedservices.intel.com/IntelSGXRootCA.der',
    ),
  ]);
  return {
    kind: 'intel',
    collateral: {
      pckCrl,
      tcbInfo,
      qeIdentity,
      rootCaCrl: new Uint8Array(await root.arrayBuffer()),
    },
  };
}

async function nvidiaMaterials(
  payload: string,
): Promise<GpuVerificationMaterials> {
  const base = 'https://nras.attestation.nvidia.com';
  const [verdict, keys] = await Promise.all([
    request(`${base}/v3/attest/gpu`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: payload,
    }),
    request(`${base}/.well-known/jwks.json`),
  ]);
  const envelope = await verdict.json();
  const entry = envelope?.[0];
  if (
    !Array.isArray(entry) ||
    entry[0] !== 'JWT' ||
    typeof entry[1] !== 'string'
  ) {
    throw new Error('NRAS response is missing its overall JWT');
  }
  return {
    kind: 'nvidia',
    attestationJwt: entry[1],
    trustedJwks: await keys.json(),
  };
}

await main();
