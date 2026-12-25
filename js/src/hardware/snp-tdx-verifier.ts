import type { VerificationFailure } from '../utils/errors';
import { VerificationError, wrapVerificationError } from '../utils/errors';

let compiled: Promise<WebAssembly.Module> | undefined;
export async function evaluate<T>(request: object): Promise<T> {
  try {
    compiled ??= import('../wasm/snp-tdx-verifier.wasm')
      .then(({ default: bytes }) => WebAssembly.compile(bytes))
      .catch((cause) => {
        compiled = undefined;
        throw cause;
      });
    const { exports } = await WebAssembly.instantiate(await compiled);
    const { memory, alloc, run } = exports as {
      memory: WebAssembly.Memory;
      alloc: (size: number) => number;
      run: (offset: number, size: number) => bigint;
    };
    const input = new TextEncoder().encode(JSON.stringify(request));
    const offset = alloc(input.length);
    new Uint8Array(memory.buffer, offset, input.length).set(input);
    const output = run(offset, input.length);
    const data = new Uint8Array(
      memory.buffer,
      Number(output >> 32n),
      Number(output & 0xffffffffn),
    );
    const response = JSON.parse(new TextDecoder().decode(data)) as
      | { result: T }
      | { error: string; check?: { code: string; reason: string } };
    if ('error' in response) {
      const { check } = response;
      if (check) {
        const details =
          check.code === 'binding.report_data_mismatch'
            ? { source: 'dstackAttestation' }
            : { reason: check.reason };
        throw new VerificationError({
          code: check.code,
          details,
        } as VerificationFailure);
      }
      throw new Error(response.error);
    }
    return response.result;
  } catch (cause) {
    throw wrapVerificationError(
      {
        code: 'quote.verification_failed',
        details: { reason: 'invalid_quote' },
      },
      cause,
    );
  }
}
