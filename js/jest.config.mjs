export default {
  moduleNameMapper: {
    '^(\\./(?:openai|anthropic|typesafe))\\.js$': '$1',
    '\\.wasm$': '<rootDir>/test/wasm.cjs',
  },
  testMatch: ['<rootDir>/test/**/*.spec.ts'],
  testTimeout: 60 * 1000,
  transform: {
    '^.+\\.tsx?$': ['ts-jest', { tsconfig: 'tsconfig.test.json' }],
    '^.+\\.m?js$': [
      'ts-jest',
      { tsconfig: { allowJs: true, module: 'CommonJS' } },
    ],
  },
  // These browser-compatible dependencies publish ESM only.
  transformIgnorePatterns: [
    '/node_modules/(?!.*(?:@freedomofpress|@noble|@panva|jose|hpke|ohttp-ts|bhttp-ts|quicvarint)/)',
  ],
};
