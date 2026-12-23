import { parse } from 'yaml';
import type { ComposeManagerAction } from '../types/compose-manager';
import { sha256 } from '../utils/common';
import { fail, isMapping, validTimestamp } from './policy';

export type ImageRef = [name: string, digest: string];
export type ManagedCompose = { text: string; images?: ImageRef[] };
export type ComposeFile = { repo: string; commit: string; path: string };
export type LoadCompose = (
  digest: string,
  entry: ComposeFile,
) => Promise<ManagedCompose>;

export async function indexComposeFile(bytes: Uint8Array) {
  // Only active files need to be decoded. Keep the exact bytes indexed by digest.
  const raw = Uint8Array.from(bytes);
  const digest = (await sha256(raw)).toString('hex');
  const file: ManagedCompose = {
    get text() {
      try {
        return new TextDecoder('utf-8', {
          ignoreBOM: true,
          fatal: true,
        }).decode(raw);
      } catch {
        return fail('image');
      }
    },
  };
  return [digest, file] as const;
}

export function stripComposeComments(text: string) {
  return text.replace(/(?:^|[ \t\r\n])#[^\r\n]*/g, ' ');
}

function imageRefs(text: string, managed = false): ImageRef[] {
  const refs: ImageRef[] = [];
  for (const [, ref, digest] of text
    .toLowerCase()
    .matchAll(
      /(?:\$\{[a-z_][a-z0-9_]*:?-)?([a-z0-9][a-z0-9._:/-]*)@(sha256:[0-9a-f]{64})\b/g,
    )) {
    const name = ref
      .replace(/^(?:index\.|registry-1\.)?docker\.io\/(?:library\/)?/, '')
      .replace(/:[^/]*$/, '');
    refs.push([name, digest]);
  }
  // Signed files can contain shell patterns that only mention the digest prefix.
  const marker = managed ? /@sha256:[0-9a-f]{64}/i : /@sha256:/i;
  if (
    (!refs.length && !managed) ||
    refs.length !== text.split(marker).length - 1
  )
    fail('image');
  return refs;
}

function mapping(value: unknown): Record<string, unknown> {
  return isMapping(value) ? value : fail('image');
}

function serviceImage(
  service: unknown,
  managed: boolean,
): ImageRef | undefined {
  const { image, build, pull_policy } = mapping(service);
  if (image === undefined) return;
  if (typeof image !== 'string') fail('image');
  if (
    managed &&
    build != null &&
    pull_policy === 'build' &&
    !image.includes('@')
  )
    return;
  if (
    image.startsWith('$') !== image.endsWith('}') ||
    !/^(?:\$\{[a-z_][a-z0-9_]*:?-)?[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}\}?$/i.test(
      image,
    )
  )
    fail('image');
  return imageRefs(image)[0];
}

export function composeImages(text: string, managed = false) {
  const refs = imageRefs(managed ? stripComposeComments(text) : text, managed);
  let requiresManager = false;
  let compose: Record<string, unknown>;
  try {
    compose = mapping(
      parse(text, { merge: true, maxAliasCount: managed ? 512 : 100 }),
    );
  } catch {
    fail('image');
  }
  const services =
    compose.services === undefined
      ? { main: compose }
      : mapping(compose.services);
  for (const service of Object.values(services)) {
    const ref = serviceImage(service, managed);
    if (!ref) continue;
    refs.push(ref);
    if (
      !managed &&
      (ref[0] === 'nearaidev/compose-manager' ||
        ref[0] === 'nearaidev/compose-manager-launcher')
    )
      requiresManager = true;
  }
  return { refs, requiresManager };
}

function actionTime(timestamp: string) {
  if (!validTimestamp(timestamp)) fail('invalid_evidence');
  const ms = Date.parse(timestamp);
  const fraction = timestamp.match(/\.(\d+)/)?.[1] ?? '';
  return (
    BigInt(Math.floor(ms / 1000)) * 1_000_000_000n +
    BigInt(fraction.padEnd(9, '0'))
  );
}

// For equal timestamps the last action in the authenticated log wins.
export function activeComposeFiles(
  actions: readonly ComposeManagerAction[],
  checkImages: (refs: ImageRef[]) => void,
) {
  const current = new Map<string, { when: bigint; digest?: string }>();
  for (const action of actions) {
    const when = actionTime(action.timestamp);
    if (action.action === 'compose_manager_started')
      checkImages(imageRefs(action.image ?? ''));
    if (action.action !== 'compose_up' && action.action !== 'compose_down')
      continue;
    if (!action.file) fail('invalid_evidence');
    const last = current.get(action.file);
    if (last && last.when > when) continue;
    const digest =
      action.action === 'compose_up' ? (action.file_sha256 ?? '') : undefined;
    current.set(action.file, { when, digest });
  }
  const active = [];
  for (const [path, { digest }] of current) {
    if (digest !== undefined) active.push({ path, digest });
  }
  if (!active.length) fail('compose_file');
  return active;
}
