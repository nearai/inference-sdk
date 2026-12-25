import { Buffer } from 'buffer';
import * as v from 'valibot';
import {
  type DstackEventLogEntrySchema,
  DstackEventLogSchema,
  SerializedDstackEventLogSchema,
} from '../schemas/hardware';
import type { AttestationEventLog } from '../types/attestation-common';
import type { RuntimeMeasurements } from '../types/verification';
import { sha384, trimHexPrefix, utf8 } from '../utils/common';
import { VerificationError } from '../utils/errors';

// dstack reserves this event type for runtime payloads, whose digest must be
// recomputed from the payload rather than trusted from the event log.
const DSTACK_RUNTIME_EVENT_TYPE = 0x08000001;

type EventLogEntry = v.InferOutput<typeof DstackEventLogEntrySchema> & {
  path: string;
};
type BootMeasurements = {
  -readonly [K in keyof RuntimeMeasurements]: RuntimeMeasurements[K];
};
type DecodeEventHexParams = {
  value: string;
  path: string;
  allowEmpty: boolean;
};

const bootFields = new Map<string, keyof BootMeasurements>([
  ['app-id', 'appId'],
  ['mr-kms', 'mrKms'],
  ['instance-id', 'instanceId'],
  ['os-image-hash', 'osImageHash'],
  ['compose-hash', 'composeHash'],
]);

/** Replay all RTMR3 events and collect boot measurements until system-ready. */
export async function verifyAndReplayRtmr3(
  eventLog: AttestationEventLog,
  quotedRtmr3: Uint8Array,
): Promise<RuntimeMeasurements> {
  const events = parseEventLog(eventLog);
  const expected = Buffer.from(quotedRtmr3);
  if (expected.length !== 48) {
    throw new VerificationError({
      code: 'measurement.rtmr3_mismatch',
      details: {
        reason: 'wrong_length',
        expectedBytes: 48,
        actualBytes: expected.length,
      },
    });
  }

  let replayed: Buffer | undefined;
  const measurements: BootMeasurements = {};
  let boot = true;

  for (const entry of events) {
    if (entry.imr !== 3) continue;
    const digest = await eventDigest(entry);
    replayed = await sha384(
      Buffer.concat([replayed ?? Buffer.alloc(48), digest]),
    );

    if (entry.event === 'system-ready') boot = false;
    if (!boot) continue;
    const field = bootFields.get(entry.event);
    if (!field) continue;
    if (measurements[field] !== undefined) {
      throw new VerificationError({
        code: 'measurement.event_log_invalid',
        details: {
          path: `${entry.path}.event`,
          reason: 'duplicate_boot_measurement',
        },
      });
    }
    measurements[field] = entry.event_payload;
  }

  if (boot) {
    throw new VerificationError({
      code: 'measurement.rtmr3_mismatch',
      details: { reason: replayed ? 'missing_system_ready' : 'no_events' },
    });
  }
  if (!replayed?.equals(expected)) {
    throw new VerificationError({
      code: 'measurement.rtmr3_mismatch',
      details: { reason: 'replay_mismatch' },
    });
  }

  return measurements;
}

function parseEventLog(eventLog: AttestationEventLog): EventLogEntry[] {
  const schema =
    typeof eventLog === 'string'
      ? SerializedDstackEventLogSchema
      : DstackEventLogSchema;
  const parsed = v.safeParse(schema, eventLog);
  if (!parsed.success) {
    throw invalidEventLogSchema(parsed.issues[0]);
  }

  return parsed.output.map((entry, index) => ({
    ...entry,
    path: `eventLog[${index}]`,
  }));
}

function invalidEventLogSchema(issue: v.BaseIssue<unknown>): VerificationError {
  if (issue.type === 'parse_json') {
    return new VerificationError({
      code: 'measurement.event_log_invalid',
      details: { path: 'eventLog', reason: 'invalid_json' },
    });
  }

  const dotPath = v.getDotPath(issue);
  const path = !dotPath
    ? 'eventLog'
    : dotPath.startsWith('[')
      ? `eventLog${dotPath}`
      : `eventLog.${dotPath}`.replace(/\.(\d+)(?=\.|$)/g, '[$1]');
  return new VerificationError({
    code: 'measurement.event_log_invalid',
    details: {
      path,
      reason: 'invalid_type',
      expected: issue.expected ?? 'valid event log',
    },
  });
}

async function eventDigest(entry: EventLogEntry): Promise<Buffer> {
  if (entry.event_type !== DSTACK_RUNTIME_EVENT_TYPE) {
    throw new VerificationError({
      code: 'measurement.event_log_invalid',
      details: {
        path: `${entry.path}.event_type`,
        reason: 'invalid_event_type',
      },
    });
  }
  if (entry.event.includes(':')) {
    throw new VerificationError({
      code: 'measurement.event_log_invalid',
      details: { path: `${entry.path}.event`, reason: 'invalid_event_name' },
    });
  }
  const payload = decodeEventHex({
    value: entry.event_payload,
    path: `${entry.path}.event_payload`,
    allowEmpty: true,
  });
  const eventType = Buffer.alloc(4);
  eventType.writeUInt32LE(DSTACK_RUNTIME_EVENT_TYPE);
  const computed = await sha384(
    Buffer.concat([eventType, utf8(`:${entry.event}:`), payload]),
  );
  if (entry.digest.length > 0 && !storedDigest(entry).equals(computed)) {
    throw new VerificationError({
      code: 'measurement.event_log_invalid',
      details: { path: `${entry.path}.digest`, reason: 'digest_mismatch' },
    });
  }
  return computed;
}

function storedDigest(entry: EventLogEntry): Buffer {
  const digest = decodeEventHex({
    value: entry.digest,
    path: `${entry.path}.digest`,
    allowEmpty: false,
  });
  if (digest.length !== 48) {
    throw new VerificationError({
      code: 'measurement.event_log_invalid',
      details: {
        path: `${entry.path}.digest`,
        reason: 'wrong_length',
        expectedBytes: 48,
        actualBytes: digest.length,
      },
    });
  }
  return digest;
}

/** dstack runtime events may legitimately carry an empty payload. */
function decodeEventHex({
  value,
  path,
  allowEmpty,
}: DecodeEventHexParams): Buffer {
  const normalized = trimHexPrefix(value);
  if (
    (!allowEmpty && normalized.length === 0) ||
    normalized.length % 2 !== 0 ||
    !/^[0-9a-fA-F]*$/.test(normalized)
  ) {
    throw new VerificationError({
      code: 'measurement.event_log_invalid',
      details: { path, reason: 'invalid_hex' },
    });
  }
  return Buffer.from(normalized, 'hex');
}
