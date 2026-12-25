import { validateModelPathSegment } from '../cloud-api/metadata';
import {
  type GoldenMeasurementsResult,
  type GoldenMeasurementsVerifier,
  runGoldenVerifier,
} from '../golden';
import type {
  AttestationVerificationResult,
  GatewaySettings,
  VerifyDeployment,
  VerifyDeploymentOptions,
  VerifyOptions,
} from '../types/deployment';
import {
  invalidInput,
  VerificationError,
  withPartialResult,
} from '../utils/errors';
import type { GatewayTransport } from './gateway';
import { resolveDeployment } from './options';
import { openSession, type Session } from './session';

export function validateModel(model: string) {
  if (!model)
    throw invalidInput({
      field: 'model',
      reason: 'missing_model',
      expected: 'a non-empty model ID',
    });
  validateModelPathSegment(model);
}

export function missingRoute({ evidence, route }: Session) {
  return evidence.models.length > 0 && !route;
}

type Authorization = VerifyOptions & {
  pinModelKey: boolean;
  isRetry?: boolean;
};

export async function authorize(
  session: Session,
  golden: GoldenMeasurementsVerifier | undefined,
  { pinModelKey, ...options }: Authorization,
) {
  if (pinModelKey && missingRoute(session))
    throw withPartialResult(
      new VerificationError({ code: 'e2ee.model_public_key_required' }),
      structuredClone(session.evidence),
    );
  if (!golden) return;
  const { gateway, models } = session.evidence;
  try {
    return await runGoldenVerifier(golden, {
      ...structuredClone({ gateway, models }),
      ...options,
    });
  } catch (error) {
    throw withPartialResult(error, structuredClone(session.evidence));
  }
}

export function deploymentResult(
  session: Session,
  golden?: GoldenMeasurementsResult,
): AttestationVerificationResult {
  // Never hand out evidence retained by an active session.
  const result: AttestationVerificationResult = structuredClone(
    session.evidence,
  );
  if (session.route) result.modelKey = { ...session.route.modelKey };
  if (session.ohttpKeyConfig)
    result.ohttpKeyConfig = session.ohttpKeyConfig.slice();
  if (golden) result.goldenMeasurements = golden;
  return result;
}

type GatewayTransportFactory<Gateway> = (options?: Gateway) => GatewayTransport;
export function bindVerifyDeployment<Gateway extends GatewaySettings>(
  connect: GatewayTransportFactory<Gateway>,
): VerifyDeployment<VerifyDeploymentOptions<Gateway>> {
  return async function verifyDeployment(model, options = {}) {
    validateModel(model);
    const config = resolveDeployment(options);
    const { forceRefresh = false } = options;
    const session = await openSession(
      model,
      config,
      connect(options.gatewayVerification),
    );
    const golden = await authorize(session, config.golden, {
      pinModelKey: true,
      forceRefresh,
    });
    return deploymentResult(session, golden);
  };
}
