import { fetchMaterial, retryVerification } from '../transport/verification';
import {
  type ComposeFile,
  indexComposeFile,
  type LoadCompose,
  type ManagedCompose,
} from './compose';
import { GoldenMeasurementsCatalog } from './match';
import { fail, type GoldenEvidence, requireEvidence } from './policy';

export type CreateDefaultGoldenMeasurementsVerifierParams = {
  catalog?: GoldenMeasurementsCatalog;
  url?: string;
  certificateIdentity?: string;
  /** Lifetime of the online catalog and its Compose files. Deployments are matched on every call. */
  catalogCacheTimeToLiveMs?: number;
};

export type GoldenMeasurementsMaterials = {
  catalogJson: Uint8Array;
  signatureBundle: string;
  composeFiles: Uint8Array[];
};

export type CatalogLoad = {
  catalog: GoldenMeasurementsCatalog;
  loadCompose?: LoadCompose;
  origin: 'fresh' | 'cached' | 'fixed';
};

export type CatalogSource = {
  getCatalog(force: boolean): Promise<CatalogLoad>;
};

const productionCatalogUrl =
  'https://github.com/nearai/golden-measurements/releases/latest/download/golden-measurements.json';

function catalogAddress(address = productionCatalogUrl) {
  const parsed = URL.parse(address);
  if (
    !parsed ||
    !/^https?:\/\/[^/]/i.test(address) ||
    /^https?:\/\/[^/?#]*@/i.test(address) ||
    /[\p{Cc}\s\\#]|%(?![0-9a-f]{2})/iu.test(address)
  )
    throw new TypeError('Invalid Golden catalog URL');
  return parsed;
}

async function latestProductionTag(): Promise<string> {
  try {
    const response = await retryVerification((signal) =>
      fetchMaterial(
        'https://github.com/nearai/golden-measurements/releases/latest',
        signal,
        { method: 'HEAD', redirect: 'manual' },
      ),
    );
    const location = response.headers.get('location') ?? '';
    const match =
      /^https:\/\/github\.com\/nearai\/golden-measurements\/releases\/tag\/(prod-\d{4}-\d{2}-\d{2}(?:\.\d+)?)$/.exec(
        location,
      );
    if ([301, 302, 303, 307, 308].includes(response.status) && match)
      return match[1];
  } catch {
    fail('unavailable');
  }
  fail('unavailable');
}

async function download(url: string) {
  try {
    const { body, status } = await retryVerification((signal) =>
      fetchMaterial(url, signal),
    );
    if (status !== 200) fail('unavailable');
    return body;
  } catch {
    fail('unavailable');
  }
}

async function downloadCatalog(source: URL, certificateIdentity?: string) {
  const catalogUrl = new URL(source);
  if (catalogUrl.href === productionCatalogUrl) {
    if (typeof window !== 'undefined' || typeof self !== 'undefined')
      fail('browser_requires_fixed_catalog');
    const tag = await latestProductionTag();
    catalogUrl.pathname = catalogUrl.pathname.replace(
      '/latest/download/',
      `/download/${tag}/`,
    );
  }
  const bundleUrl = new URL(catalogUrl);
  bundleUrl.pathname += '.sigstore.json';
  const [catalogJson, bundle] = await Promise.all([
    download(catalogUrl.href),
    download(bundleUrl.href),
  ]);
  const signatureBundle = new TextDecoder().decode(bundle);
  const catalog = await GoldenMeasurementsCatalog.fromSigned(
    catalogJson,
    signatureBundle,
    [],
    certificateIdentity,
  );
  return { catalog, catalogJson, signatureBundle };
}

export function composeFileUrl(entry: ComposeFile) {
  const repo =
    /^https:\/\/github\.com\/([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+)$/.exec(
      entry.repo,
    )?.[1];
  if (
    !repo ||
    repo.split('/').some((part) => part === '.' || part === '..') ||
    !/^[a-f0-9]{40}$/.test(entry.commit) ||
    !/^[a-zA-Z0-9_./-]+$/.test(entry.path) ||
    entry.path.split('/').includes('..')
  )
    fail('compose_file');
  return `https://raw.githubusercontent.com/${repo}/${entry.commit}/${entry.path}`;
}

function createComposeLoader(archive?: Uint8Array[]): LoadCompose {
  const files = new Map<string, Promise<ManagedCompose>>();
  async function downloadFile(digest: string, entry: ComposeFile) {
    const bytes = await download(composeFileUrl(entry));
    const [actual, file] = await indexComposeFile(bytes);
    if (actual !== digest) fail('compose_digest');
    archive?.push(bytes);
    return file;
  }
  return (digest, entry) => {
    const cached = files.get(digest);
    if (cached) return cached;
    const pending = downloadFile(digest, entry);
    files.set(digest, pending);
    void pending.catch(() => files.delete(digest));
    return pending;
  };
}

/** Download and verify the signed catalog and active Compose files for offline use. */
export async function fetchGoldenMeasurementsMaterials({
  gateway,
  models,
  url,
  certificateIdentity,
}: GoldenEvidence & {
  url?: string;
  certificateIdentity?: string;
}): Promise<GoldenMeasurementsMaterials> {
  requireEvidence({ gateway, models });
  const { catalog, catalogJson, signatureBundle } = await downloadCatalog(
    catalogAddress(url),
    certificateIdentity,
  );
  const composeFiles: Uint8Array[] = [];
  await catalog.match({ gateway, models }, createComposeLoader(composeFiles));
  return { catalogJson, signatureBundle, composeFiles };
}

export function createCatalogSource({
  catalog,
  url,
  certificateIdentity,
  catalogCacheTimeToLiveMs,
}: CreateDefaultGoldenMeasurementsVerifierParams = {}): CatalogSource {
  if (catalog !== undefined) {
    if (
      url !== undefined ||
      certificateIdentity !== undefined ||
      catalogCacheTimeToLiveMs !== undefined
    )
      throw new TypeError(
        'Choose either a fixed Golden catalog or online options',
      );
    return { getCatalog: async () => ({ catalog, origin: 'fixed' }) };
  }
  const ttl = catalogCacheTimeToLiveMs ?? 3_600_000;
  if (!Number.isFinite(ttl) || ttl < 0)
    throw new TypeError('Invalid Golden cache lifetime');
  const address = catalogAddress(url);
  let cached: { load: CatalogLoad; expiresAt: number } | undefined;
  let pending: Promise<CatalogLoad> | undefined;

  return {
    async getCatalog(force) {
      if (!force && cached && Date.now() < cached.expiresAt)
        return { ...cached.load, origin: 'cached' };
      pending ??= downloadCatalog(address, certificateIdentity)
        .then(({ catalog }) => {
          const load: CatalogLoad = {
            catalog,
            loadCompose: createComposeLoader(),
            origin: 'fresh',
          };
          if (ttl) cached = { load, expiresAt: Date.now() + ttl };
          return load;
        })
        .finally(() => {
          pending = undefined;
        });
      return pending;
    },
  };
}
