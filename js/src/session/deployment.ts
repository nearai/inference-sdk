import { validateModelPathSegment } from '../cloud-api/metadata';
import {
  type GoldenMeasurementsVerifier,
  isGoldenMismatch,
  runGoldenVerifier,
} from '../golden';
import { type DeploymentConfig, resolveDeployment } from '../inference/options';
import type {
  AttestationVerificationResult,
  GatewaySettings,
  VerifyOptions,
} from '../types/inference-client';
import type {
  VerifyDeployment,
  VerifyDeploymentOptions,
} from '../types/standalone';
import { awaitWithAbort } from '../utils/abort';
import { invalidInput, withPartialResult } from '../utils/errors';
import { establishSession, nextCandidate, type Session } from './gateway';
import type { GatewayTransport } from './transport';

type GoldenCheckOptions = VerifyOptions & { isRetry?: boolean };

async function checkGolden(
  session: Session,
  verify: GoldenMeasurementsVerifier,
  options: GoldenCheckOptions,
) {
  const { gateway, models } = session.evidence;
  try {
    const summary = await runGoldenVerifier(verify, {
      ...structuredClone({ gateway, models }),
      ...options,
    });
    return { session, summary };
  } catch (error) {
    throw withPartialResult(error, structuredClone(session.evidence));
  }
}

export class Sessions {
  #config: DeploymentConfig;
  #transport: GatewayTransport;
  #cached = new Map<string, { session: Session; expiresAt: number }>();
  #pending = new Map<string, Promise<Session>>();

  constructor(config: DeploymentConfig, transport: GatewayTransport) {
    this.#config = config;
    this.#transport = transport;
  }

  async #authorize(model: string, forceRefresh = false) {
    if (!model)
      throw invalidInput({
        field: 'model',
        reason: 'missing_model',
        expected: 'a non-empty model ID',
      });
    validateModelPathSegment(model);
    const { golden } = this.#config;
    const { session, cached } = await this.#load(model, forceRefresh);
    if (!golden) return { session, summary: undefined };

    try {
      return await checkGolden(session, golden, { forceRefresh });
    } catch (error) {
      if (!cached || !isGoldenMismatch(error)) throw error;
    }

    const fresh = await this.#load(model, true);
    return checkGolden(fresh.session, golden, { isRetry: true });
  }

  async verifyDeployment(
    model: string,
    forceRefresh = false,
  ): Promise<AttestationVerificationResult> {
    const { session, summary } = await this.#authorize(model, forceRefresh);
    const result: AttestationVerificationResult = structuredClone(
      session.evidence,
    );
    if (session.route) result.modelKey = { ...session.route.modelKey };
    if (session.ohttpKeyConfig)
      result.ohttpKeyConfig = new Uint8Array(session.ohttpKeyConfig);
    if (summary) result.goldenMeasurements = summary;
    return result;
  }

  async forRequest(model: string, signal?: AbortSignal): Promise<Session> {
    signal?.throwIfAborted();
    const operation = this.#authorize(model);
    const { session } = await (signal
      ? awaitWithAbort(operation, signal)
      : operation);
    return session;
  }

  rejectKey(model: string, session: Session) {
    const entry = this.#cached.get(model);
    if (entry?.session !== session) return;
    const next = nextCandidate(session);
    if (next) entry.session = next;
    else this.#cached.delete(model);
  }

  async #load(model: string, forceRefresh: boolean) {
    const now = Date.now();
    for (const [id, entry] of this.#cached) {
      if (entry.expiresAt <= now) this.#cached.delete(id);
    }
    const hit = !forceRefresh && this.#cached.get(model);
    if (hit) return { session: hit.session, cached: true };

    let work = this.#pending.get(model);
    if (!work) {
      work = this.#refresh(model).finally(() => this.#pending.delete(model));
      this.#pending.set(model, work);
    }
    const session = await work;
    return { session, cached: false };
  }

  async #refresh(model: string) {
    const session = await establishSession(
      model,
      this.#config,
      this.#transport,
    );
    const ttl = this.#config.sessionTtl;
    if (ttl) this.#cached.set(model, { session, expiresAt: Date.now() + ttl });
    return session;
  }
}

type GatewayTransportFactory<Gateway> = (options?: Gateway) => GatewayTransport;

export function bindVerifyDeployment<Gateway extends GatewaySettings>(
  createGatewayTransport: GatewayTransportFactory<Gateway>,
): VerifyDeployment<VerifyDeploymentOptions<Gateway>> {
  return async function verifyDeployment(model, options = {}) {
    const sessions = new Sessions(
      resolveDeployment(options),
      createGatewayTransport(options.gatewayVerification),
    );
    return sessions.verifyDeployment(model, options.forceRefresh);
  };
}
