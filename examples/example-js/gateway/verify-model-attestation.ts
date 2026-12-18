import {
  type AmdCpuVerifier,
  AttestationClient,
  type CpuCollateral,
  createDefaultAmdCpuVerifier,
  type GpuCollateral,
  type ModelAttestation,
  type ModelCollateralParams,
  parseModelCollateralParams,
  verifyModelAttestation,
} from '@nearai/inference-sdk/node';

const BASE_URL = process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/';
const AMD_MODEL = 'deepseek-ai/DeepSeek-V4.1-Flash-1214';

const http: typeof fetch = (url, init) => {
  const timeout = AbortSignal.timeout(45_000);
  const signal = init?.signal
    ? AbortSignal.any([init.signal, timeout])
    : timeout;
  return fetch(url, { ...init, signal, redirect: 'error' });
};

const client = new AttestationClient({ baseUrl: BASE_URL, fetch: http });
const verifyAmd = createDefaultAmdCpuVerifier();
const requireEmbeddedChain = process.argv.includes('--require-embedded-chain');
const customAmd: AmdCpuVerifier = (evidence) => {
  if (requireEmbeddedChain && evidence.certChain.length === 0)
    throw new Error('This application requires embedded AMD certificates');
  return verifyAmd(evidence);
};

async function verifyModel(model: string, amd?: AmdCpuVerifier) {
  const { attestations, clientBinding } = await client.fetchModelAttestations({
    model,
    signingAlgo: 'ed25519',
  });
  if (attestations.length === 0)
    throw new Error(`No attestation returned for ${model}`);

  for (const attestation of attestations) {
    const options = amd
      ? { verifiers: { cpu: { amd } } }
      : { collateral: await fetchCollateral(attestation) };
    const verified = await verifyModelAttestation({
      attestation,
      clientBinding,
      ...options,
    });
    const measurements = verified.deployment.runtimeMeasurements;
    if (amd && !measurements.snpLaunchMeasurement)
      throw new Error('Expected an AMD SEV-SNP report');
    console.log({
      model,
      ...measurements,
      tcb: verified.tcbStatus,
      gpu: verified.gpuEvidence,
      composeManagerVerified: verified.deployment.composeManager !== undefined,
    });
  }
}

async function fetchCollateral(attestation: ModelAttestation) {
  const params = await parseModelCollateralParams(attestation);
  const [cpu, gpu, composeManager] = await Promise.all([
    params.cpu.kind === 'amd'
      ? amdCollateral(params.cpu)
      : intelCollateral(params.cpu),
    attestation.nvidiaPayload === undefined
      ? undefined
      : nvidiaCollateral(attestation.nvidiaPayload),
    params.composeManager === undefined
      ? undefined
      : intelCollateral(params.composeManager),
  ]);
  return { cpu, gpu, composeManager };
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

async function amdCollateral(
  params: Extract<ModelCollateralParams['cpu'], { kind: 'amd' }>,
): Promise<CpuCollateral> {
  const get = async (path: string) =>
    new Uint8Array(
      await (await request(`https://kdsintf.amd.com${path}`)).arrayBuffer(),
    );
  const crl = await get(params.crlPath);
  if (!params.vcekPath || !params.chainPath)
    return { kind: 'amd', collateral: { crl } };
  const [vcek, chain] = await Promise.all([
    get(params.vcekPath),
    get(params.chainPath),
  ]);
  return { kind: 'amd', collateral: { crl, vcek, chain } };
}

async function intelCollateral({
  fmspc,
  ca,
}: {
  fmspc: string;
  ca: string;
}): Promise<CpuCollateral> {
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

async function nvidiaCollateral(payload: string): Promise<GpuCollateral> {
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
    requestPayload: payload,
    attestationJwt: entry[1],
    trustedJwks: await keys.json(),
  };
}

const model = process.env.NEARAI_MODEL;
const useAmd = model === AMD_MODEL || requireEmbeddedChain;
const examples = model
  ? [{ model, amd: useAmd ? customAmd : undefined }]
  : [{ model: 'z-ai/glm-5.3-flash' }, { model: AMD_MODEL, amd: customAmd }];

for (const { model, amd } of examples) {
  try {
    await verifyModel(model, amd);
  } catch (error) {
    console.error(`Attestation rejected for ${model}`, error);
    process.exitCode = 1;
  }
}
