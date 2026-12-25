import type { GatewayTransport } from '../deployment/gateway';
import {
  nextCandidate,
  openSession,
  type Session,
} from '../deployment/session';
import {
  authorize,
  deploymentResult,
  missingRoute,
  validateModel,
} from '../deployment/verify';
import { canRefreshGolden } from '../golden';
import { awaitWithAbort } from '../utils/abort';
import { isPqAlgorithm } from '../utils/algorithms';
import type { ClientConfig } from './options';

type CachedDeployment = { session: Session; expiresAt: number };
type Access = { pinModelKey: boolean; forceRefresh: boolean };

export class Deployments {
  #config: ClientConfig;
  #transport: GatewayTransport;
  #entries = new Map<string, CachedDeployment>();
  #pending = new Map<string, Promise<Session>>();

  constructor(config: ClientConfig, transport: GatewayTransport) {
    this.#config = config;
    this.#transport = transport;
  }

  async verify(model: string, forceRefresh = false) {
    const { session, golden } = await this.#authorize(model, {
      pinModelKey: true,
      forceRefresh,
    });
    return deploymentResult(session, golden);
  }

  async forRequest(model: string, signal?: AbortSignal, pinModelKey = true) {
    signal?.throwIfAborted();
    const pending = this.#authorize(model, {
      pinModelKey,
      forceRefresh: false,
    });
    const access = await (signal ? awaitWithAbort(pending, signal) : pending);
    return access.session;
  }

  invalidate(model: string, session: Session) {
    if (this.#entries.get(model)?.session === session)
      this.#entries.delete(model);
  }

  rejectKey(model: string, session: Session) {
    const entry = this.#entries.get(model);
    if (!entry || entry.session.route !== session.route) return;
    const next = nextCandidate(session);
    if (next) entry.session = next;
    else this.#entries.delete(model);
  }

  async #authorize(model: string, access: Access) {
    validateModel(model);
    const { golden } = this.#config;
    const cached = this.#lookup(model);
    if (!cached || access.forceRefresh) {
      const session = await this.#load(model);
      return { session, golden: await authorize(session, golden, access) };
    }
    const session = await this.#reuse(model, cached);
    try {
      return { session, golden: await authorize(session, golden, access) };
    } catch (error) {
      if (!golden || !canRefreshGolden(error, 'attestations')) throw error;
    }
    const fresh = await this.#load(model);
    const retry = { pinModelKey: access.pinModelKey, isRetry: true };
    return { session: fresh, golden: await authorize(fresh, golden, retry) };
  }

  #lookup(model: string) {
    const now = Date.now();
    for (const [id, entry] of this.#entries)
      if (entry.expiresAt <= now) this.#entries.delete(id);
    return this.#entries.get(model)?.session;
  }

  async #load(model: string) {
    const existing = this.#pending.get(model);
    if (existing) return this.#reuse(model, await existing);
    const load = openSession(model, this.#config, this.#transport);
    this.#pending.set(model, load);
    try {
      const session = await load;
      const ttl = this.#config.sessionTtl;
      if (ttl && !missingRoute(session))
        this.#entries.set(model, { session, expiresAt: Date.now() + ttl });
      return session;
    } finally {
      this.#pending.delete(model);
    }
  }

  #reuse(model: string, session: Session) {
    // An unpinned PQ connection must authenticate its Gateway again on each attempt.
    if (
      isPqAlgorithm(session.signingAlgo) &&
      session.route &&
      session.evidence.gateway.tlsBinding.kind === 'none'
    )
      return openSession(model, this.#config, this.#transport, session);
    return session;
  }
}
