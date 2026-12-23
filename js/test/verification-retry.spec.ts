import {
  fetchMaterial,
  retryVerification,
  verificationDeadline,
} from '../src/transport/verification';

const url = 'https://example.test/material';
const request = (signal: AbortSignal) => fetchMaterial(url, signal);
const reset = () =>
  Object.assign(new Error('connection reset'), { code: 'ECONNRESET' });

beforeEach(() => {
  jest.useFakeTimers();
  jest.spyOn(Math, 'random').mockReturnValue(0);
});

afterEach(() => {
  jest.restoreAllMocks();
  jest.useRealTimers();
});

test('backs off for transient transport failures and stops after two retries', async () => {
  const times: number[] = [];
  jest.spyOn(globalThis, 'fetch').mockImplementation(async () => {
    times.push(performance.now());
    throw new TypeError('fetch failed', { cause: reset() });
  });
  const result = expect(retryVerification(request)).rejects.toThrow(
    'fetch failed',
  );
  await jest.advanceTimersByTimeAsync(1500);
  await result;
  expect(times).toEqual([0, 500, 1500]);
});

test('uses the status before reading the error body and retries an interrupted success body', async () => {
  const cancel = jest.fn();
  const interrupted = new ReadableStream({
    start(controller) {
      controller.error(reset());
    },
  });
  const get = jest
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(
      new Response(new ReadableStream({ cancel }), {
        status: 408,
        headers: { 'Retry-After': '2' },
      }),
    )
    .mockResolvedValueOnce(new Response(interrupted))
    .mockResolvedValueOnce(new Response('ok'));
  const result = retryVerification(request);
  await jest.advanceTimersByTimeAsync(1999);
  expect(cancel).toHaveBeenCalledTimes(1);
  expect(get).toHaveBeenCalledTimes(1);
  await jest.advanceTimersByTimeAsync(1000);
  expect(get).toHaveBeenCalledTimes(2);
  await jest.advanceTimersByTimeAsync(1);
  expect((await result).body).toEqual(new TextEncoder().encode('ok'));
  expect(get).toHaveBeenCalledTimes(3);
});

test('consecutive Intel resources can share a deadline including time spent reading the body', async () => {
  const deadline = verificationDeadline();
  const get = jest
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(
      new Response(
        new ReadableStream({
          start(controller) {
            setTimeout(() => controller.close(), 28000);
          },
        }),
      ),
    )
    .mockResolvedValueOnce(
      new Response(null, { status: 503, headers: { 'Retry-After': '2' } }),
    );
  const first = retryVerification(request, { deadline });
  await jest.advanceTimersByTimeAsync(28000);
  await first;
  await expect(retryVerification(request, { deadline })).rejects.toMatchObject({
    status: 503,
  });
  expect(get).toHaveBeenCalledTimes(2);
});

test.each([400, 401, 403, 404, 409])(
  'does not retry HTTP %i',
  async (status) => {
    const get = jest
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(
        new Response(null, { status, headers: { 'Retry-After': '0' } }),
      );
    await expect(retryVerification(request)).rejects.toMatchObject({ status });
    expect(get).toHaveBeenCalledTimes(1);
  },
);

test('stops waiting when the download deadline expires', async () => {
  const controller = new AbortController();
  const get = jest.spyOn(globalThis, 'fetch').mockRejectedValue(reset());
  const pending = retryVerification(request, {
    deadline: { signal: controller.signal, expiresAt: 30000 },
  });
  await jest.advanceTimersByTimeAsync(100);
  controller.abort();
  await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
  expect(get).toHaveBeenCalledTimes(1);
});
