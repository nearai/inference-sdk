import type { ModelKey } from '../encryption/model-key';
import type { E2EE_V4_SUPPORTED_ENDPOINTS } from '../encryption/v4/protocol';
import type { ModelResponseContext } from './verification';

/** Supported E2EE protocol versions. */
export type E2eeVersion = 3 | 4;

/** Endpoint paths supported by the E2EE v4 whole-body envelope protocol. */
export type E2eeV4EndpointPath = (typeof E2EE_V4_SUPPORTED_ENDPOINTS)[number];

export type PrepareE2eeChatRequestParams = {
  readonly keyMode?: 'ephemeral';
  readonly request: Request;
  readonly modelKey: ModelKey;
  /** Protocol version to use (`3` for field-level E2EE, `4` for whole-body v4). Defaults to `4`. */
  readonly version?: E2eeVersion;
};

export type PrepareE2eeV4RequestParams = {
  readonly keyMode?: 'ephemeral';
  readonly request: Request;
  readonly modelKey: ModelKey;
  /** Canonical endpoint path bound into v4 request AAD. Inferred from `request.url` when omitted. */
  readonly endpointPath?: E2eeV4EndpointPath;
};

/** One encrypted request and the matching response decryption operation. */
export type PreparedE2eeRequest = Partial<ModelResponseContext> & {
  readonly request: Request;
  /** Decrypt JSON or SSE; unsuccessful HTTP responses pass through unchanged. */
  readonly decryptResponse: (response: Response) => Promise<Response>;
};

export type ModelKeyOptions = {
  /** Select a replica key for Chat E2EE v4. Encrypted ML-DSA requests select one automatically. */
  readonly modelKeyMode?: 'ephemeral';
};
