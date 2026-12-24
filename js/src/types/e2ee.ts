import type { ClassicalSigningAlgo, SigningAlgo } from './attestation-common';

/** Supported E2EE protocol versions. */
export type E2eeVersion = 3 | 4;

/** Endpoint paths supported by the E2EE v4 whole-body envelope protocol. */
export type E2eeV4EndpointPath =
  | '/v1/chat/completions'
  | '/v1/completions'
  | '/v1/embeddings'
  | '/v1/rerank'
  | '/v1/score'
  | '/v1/images/generations';

export type ClassicalE2eeModelKey = {
  readonly signingAlgo: ClassicalSigningAlgo;
  /** Hexadecimal model public key, obtained from verified attestation evidence. */
  readonly publicKey: string;
};

/** Use keys from the same verified model attestation. ML-DSA requires v4. */
export type E2eeModelKey =
  | ClassicalE2eeModelKey
  | {
      readonly signingAlgo: Exclude<SigningAlgo, ClassicalSigningAlgo>;
      /** Hexadecimal ML-DSA signing public key. */
      readonly publicKey: string;
      /** Hexadecimal X-Wing public key from the verified report. */
      readonly encryptionPublicKey: string;
    };

export type PrepareE2eeChatRequestParams = {
  readonly keyMode?: 'ephemeral';
  readonly request: Request;
  readonly modelKey: E2eeModelKey;
  /** Protocol version to use (`3` for field-level E2EE, `4` for whole-body v4). Defaults to `4`. */
  readonly version?: E2eeVersion;
};

export type PrepareE2eeV4RequestParams = {
  readonly keyMode?: 'ephemeral';
  readonly request: Request;
  readonly modelKey: E2eeModelKey;
  /** Canonical endpoint path bound into v4 request AAD. Inferred from `request.url` when omitted. */
  readonly endpointPath?: E2eeV4EndpointPath;
};

/** One encrypted request and the matching response decryption operation. */
export type PreparedE2eeChatRequest = {
  readonly request: Request;
  /** V4 receipt inputs. Retain these alongside the exact encrypted bodies. */
  readonly endpointPath?: E2eeV4EndpointPath;
  readonly requestNonce?: Uint8Array;
  /** Decrypt JSON or SSE; unsuccessful HTTP responses pass through unchanged. */
  readonly decryptResponse: (response: Response) => Promise<Response>;
};
