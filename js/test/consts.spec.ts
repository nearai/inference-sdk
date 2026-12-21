test.each(['window', 'worker'])(
  'uses vendor attestation endpoints in a browser %s',
  (context) => {
    const scope: { self?: unknown; window?: unknown } = globalThis;
    scope.self = globalThis;
    if (context === 'window') scope.window = globalThis;
    try {
      jest.isolateModules(() => {
        const {
          INTEL_PCCS_API_URL,
          NVIDIA_GPU_VERIFIER_API_URL,
        } = require('../src/utils/consts');
        expect(INTEL_PCCS_API_URL).toBe(
          'https://api.trustedservices.intel.com',
        );
        expect(NVIDIA_GPU_VERIFIER_API_URL).toBe(
          'https://nras.attestation.nvidia.com/v3/attest/gpu',
        );
      });
    } finally {
      delete scope.window;
      delete scope.self;
    }
  },
);
