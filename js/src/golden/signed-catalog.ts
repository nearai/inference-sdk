import { SigstoreVerifier } from '@freedomofpress/sigstore-browser';
import * as v from 'valibot';
import { sha256 } from '../utils/common';
import { VerificationError } from '../utils/errors';
import { fail, isMapping, validTimestamp } from './policy';
// Keep the offline root aligned with sigstore-trust-root's production bundle.
import sigstoreTrustedRoot from './sigstore-trusted-root.json';

const schemaVersion = 1;
const productionCertificateIdentity =
  'https://github.com/nearai/golden-measurements/.github/workflows/publish.yml@refs/heads/main';
const issuer = 'https://token.actions.githubusercontent.com';
const nonempty = v.pipe(v.string(), v.nonEmpty());
const timestamp = v.pipe(v.string(), v.check(validTimestamp));
const windowFields = {
  valid_from: timestamp,
  revoked_at: v.optional(timestamp),
};
const shapeFields = {
  valid_from: v.optional(timestamp),
  // Every signed constraint counts, including keys that v.record filters out.
  vm_config: v.optional(
    v.custom<Record<string, string | number | boolean>>(
      (value) =>
        isMapping(value) &&
        Object.values(value).every(
          (item) =>
            typeof item === 'string' ||
            typeof item === 'boolean' ||
            Number.isFinite(item),
        ),
    ),
  ),
};
const measurement = v.pipe(v.string(), v.regex(/^[0-9a-f]{96}$/));
// Golden v1 identifies the platform by its measurement fields. Only those are mutually exclusive.
const tdxRegisters = ['mrtd', 'rtmr0', 'rtmr1', 'rtmr2'] as const;
const absent = v.optional(v.never());
const shape = v.union([
  v.pipe(
    v.object({
      ...shapeFields,
      ...v.entriesFromList(tdxRegisters, measurement),
      measurement: absent,
    }),
    v.transform((s) => ({
      platform: 'tdx' as const,
      registers: tdxRegisters.map((key) => s[key]),
      valid_from: s.valid_from,
      vm_config: s.vm_config,
    })),
  ),
  v.pipe(
    v.object({
      ...shapeFields,
      ...v.entriesFromList(tdxRegisters, absent),
      measurement,
    }),
    v.transform((s) => ({ ...s, platform: 'snp' as const })),
  ),
]);
const snapshot = v.object({
  schema_version: v.literal(schemaVersion),
  published_at: timestamp,
  compose_files: v.record(
    v.string(),
    v.object({
      ...windowFields,
      commit: nonempty,
      repo: nonempty,
      path: nonempty,
    }),
  ),
  environment: v.literal('prod'),
  signing: v.object({
    certificate_identity: v.string(),
    oidc_issuer: v.literal(issuer),
  }),
  keys: v.object({
    app_ids: v.object({ cloud_api: nonempty, inference: nonempty }),
    accepted_mr_kms: v.array(v.string()),
  }),
  os_images: v.record(
    v.string(),
    v.object({ ...windowFields, kind: nonempty, shapes: v.array(shape) }),
  ),
  images: v.record(v.string(), v.record(v.string(), v.object(windowFields))),
});

export type Snapshot = v.InferOutput<typeof snapshot>;

export async function verifySignedCatalog(
  catalogJson: Uint8Array,
  signatureBundle: string,
  certificateIdentity = productionCertificateIdentity,
) {
  const catalogBytes = Uint8Array.from(catalogJson);
  try {
    const signature = JSON.parse(signatureBundle);
    if ('dsseEnvelope' in signature) fail('signature');
    const verifier = new SigstoreVerifier({ bundleVersions: ['0.3'] });
    await verifier.loadSigstoreRoot(sigstoreTrustedRoot);
    if (
      !(await verifier.verifyArtifact(
        certificateIdentity,
        issuer,
        signature,
        catalogBytes,
      ))
    )
      fail('signature');
  } catch {
    fail('signature');
  }

  const data = parseSnapshot(catalogBytes, certificateIdentity);
  return {
    data,
    digest: (await sha256(catalogBytes)).toString('hex'),
    catalogBytes,
  };
}

function parseSnapshot(
  catalogBytes: Uint8Array,
  certificateIdentity: string,
): Snapshot {
  let value: unknown;
  try {
    value = JSON.parse(
      new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(
        catalogBytes,
      ),
    );
  } catch {
    fail('snapshot');
  }
  const header = v.safeParse(v.object({ schema_version: v.number() }), value);
  if (!header.success) fail('snapshot');
  const actual = header.output.schema_version;
  if (!Number.isSafeInteger(actual) || actual < 1) fail('snapshot');
  if (actual !== schemaVersion)
    throw new VerificationError({
      code: 'policy.golden_measurements',
      details: {
        reason: 'unsupported_schema_version',
        actual,
        supported: [schemaVersion],
      },
    });
  const parsed = v.safeParse(snapshot, value);
  if (
    !parsed.success ||
    parsed.output.signing.certificate_identity !== certificateIdentity
  )
    fail('snapshot');
  return parsed.output;
}
