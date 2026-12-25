import { fetchMaterial, retryVerification } from '../transport/verification';
import { GoldenMeasurementsCatalog } from './catalog';
import {
  type ComposeFile,
  indexComposeFile,
  type LoadCompose,
  type ManagedCompose,
} from './compose';
import { fail, type GoldenEvidence, requireEvidence } from './policy';

export type FetchGoldenMeasurementsCatalogParams = GoldenEvidence & {
  url?: string;
  certificateIdentity?: string;
};

export type CreateDefaultGoldenMeasurementsVerifierParams = {
  catalog?: GoldenMeasurementsCatalog;
  url?: string;
  certificateIdentity?: string;
  /** Lifetime of the online catalog and its Compose files. Deployments are matched on every call. */
  catalogCacheTimeToLiveMs?: number;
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

async function downloadCatalog(catalogUrl: URL, certificateIdentity?: string) {
  const bundleUrl = new URL(catalogUrl);
  bundleUrl.pathname += '.sigstore.json';
  const [catalogJson, bundle] = await Promise.all([
    download(catalogUrl.href),
    download(bundleUrl.href),
  ]);
  const signatureBundle = new TextDecoder().decode(bundle);
  return GoldenMeasurementsCatalog.fromSigned(
    catalogJson,
    signatureBundle,
    [],
    certificateIdentity,
  );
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

async function downloadComposeFile(digest: string, entry: ComposeFile) {
  const bytes = await download(composeFileUrl(entry));
  const [actual, file] = await indexComposeFile(bytes);
  if (actual !== digest) fail('compose_digest');
  return file;
}

function createComposeLoader(): LoadCompose {
  const files = new Map<string, Promise<ManagedCompose>>();
  return (digest, entry) => {
    const cached = files.get(digest);
    if (cached) return cached;
    const pending = downloadComposeFile(digest, entry);
    files.set(digest, pending);
    void pending.catch(() => files.delete(digest));
    return pending;
  };
}

/** Authenticate the catalog and fetch the active Compose files for offline verification. */
export async function fetchGoldenMeasurementsCatalog({
  gateway,
  models,
  url,
  certificateIdentity,
}: FetchGoldenMeasurementsCatalogParams): Promise<GoldenMeasurementsCatalog> {
  requireEvidence({ gateway, models });
  const catalog = await downloadCatalog(
    catalogAddress(url),
    certificateIdentity,
  );
  await catalog.collectComposeFiles({ gateway, models }, downloadComposeFile);
  return catalog;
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
        .then((catalog) => {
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
