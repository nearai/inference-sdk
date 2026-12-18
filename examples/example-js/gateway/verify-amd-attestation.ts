import {
  type AmdCpuVerifier,
  AttestationClient,
  createDefaultAmdCpuVerifier,
  verifyModelAttestation,
} from '@nearai/inference-sdk/node';

const model =
  process.env.NEARAI_MODEL ?? 'deepseek-ai/DeepSeek-V4.1-Flash-1214';
const client = new AttestationClient({
  baseUrl: process.env.NEARAI_BASE_URL ?? 'https://cloud-api.near.ai/v1/',
});

const verifyAmd = createDefaultAmdCpuVerifier();
const requireEmbeddedChain = process.argv.includes('--require-embedded-chain');
const amd: AmdCpuVerifier = (evidence) => {
  if (requireEmbeddedChain && evidence.certChain.length === 0)
    throw new Error('This application requires embedded AMD certificates');
  return verifyAmd(evidence);
};

const { attestations, clientBinding } = await client.fetchModelAttestations({
  model,
  signingAlgo: 'ed25519',
});
if (!attestations.length)
  throw new Error(`No attestation returned for ${model}`);

for (const attestation of attestations) {
  try {
    const verified = await verifyModelAttestation({
      attestation,
      clientBinding,
      verifiers: { cpu: { amd } },
    });
    const { snpLaunchMeasurement } = verified.deployment.runtimeMeasurements;
    if (!snpLaunchMeasurement)
      throw new Error('Expected an AMD SEV-SNP report');
    console.log({ model, snpLaunchMeasurement });
  } catch (error) {
    console.error('Attestation rejected', error);
    process.exitCode = 1;
    break;
  }
}
