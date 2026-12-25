import {
  type ComposeFile,
  indexComposeFile,
  type LoadCompose,
  type ManagedCompose,
} from './compose';
import {
  type GoldenMeasurementsResult,
  matchCatalog,
  resolveComposeFiles,
} from './match';
import { fail, type GoldenEvidence } from './policy';
import { type Snapshot, verifySignedCatalog } from './signed-catalog';

/** Original signed bytes and Compose files for an independent offline check. */
export type GoldenMeasurementsMaterials = {
  catalogJson: Uint8Array;
  signatureBundle: string;
  composeFiles: Uint8Array[];
};

/** A verified production snapshot shared by Gateway and model policies. */
export class GoldenMeasurementsCatalog {
  #data: Snapshot;
  #catalogJson: Uint8Array;
  #signatureBundle: string;
  #composeFiles: Map<string, ManagedCompose>;

  private constructor(
    data: Snapshot,
    readonly digest: string,
    catalogJson: Uint8Array,
    signatureBundle: string,
    composeFiles: Map<string, ManagedCompose>,
  ) {
    this.#data = data;
    this.#catalogJson = catalogJson;
    this.#signatureBundle = signatureBundle;
    this.#composeFiles = composeFiles;
  }

  static async fromSigned(
    catalogJson: Uint8Array,
    signatureBundle: string,
    composeFiles: Uint8Array[] = [],
    certificateIdentity?: string,
  ): Promise<GoldenMeasurementsCatalog> {
    const { data, digest, catalogBytes } = await verifySignedCatalog(
      catalogJson,
      signatureBundle,
      certificateIdentity,
    );
    return new GoldenMeasurementsCatalog(
      data,
      digest,
      catalogBytes,
      signatureBundle,
      new Map(await Promise.all(composeFiles.map(indexComposeFile))),
    );
  }

  /** Save the original inputs for GoldenMeasurementsCatalog.fromSigned. */
  exportMaterials(): GoldenMeasurementsMaterials {
    return {
      catalogJson: this.#catalogJson.slice(),
      signatureBundle: this.#signatureBundle,
      composeFiles: Array.from(this.#composeFiles.values(), (file) =>
        file.bytes.slice(),
      ),
    };
  }

  /** @internal */
  async collectComposeFiles(
    { gateway, models }: GoldenEvidence,
    load: LoadCompose,
  ) {
    const selected = new Map<string, ComposeFile>();
    for (const report of [gateway, ...models]) {
      const manager = report.deployment.composeManager;
      if (!manager) continue;
      const files = resolveComposeFiles(this.#data, manager.actions);
      for (const { digest, entry } of files) selected.set(digest, entry);
    }
    for (const [digest, entry] of selected)
      this.#composeFiles.set(digest, await load(digest, entry));
  }

  /** @internal */
  match(
    evidence: GoldenEvidence,
    download?: LoadCompose,
  ): Promise<GoldenMeasurementsResult> {
    return matchCatalog(
      this.#data,
      this.digest,
      evidence,
      async (digest, entry) => {
        const file = this.#composeFiles.get(digest);
        if (file) return file;
        if (!download) fail('missing_compose_file');
        return download(digest, entry);
      },
    );
  }
}
