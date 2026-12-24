import {
  listModelCatalog,
  listModels,
  retrieveModel,
} from '@nearai/inference-sdk';

const BASE_URL = process.env.NEARAI_BASE_URL;
const MODEL = process.env.NEARAI_MODEL ?? 'z-ai/glm-5.3-flash';

async function main(): Promise<void> {
  const cloud = { baseUrl: BASE_URL };
  const available = await listModels(cloud);
  console.log(`Available models: ${available.data.length}`);

  const page = await listModelCatalog({ ...cloud, limit: 5, offset: 0 });
  for (const entry of page.models) {
    console.log(`${entry.modelId} (${entry.metadata.providerType})`);
  }

  const entry = await retrieveModel({ ...cloud, model: MODEL });
  // Catalog flags describe capabilities. Use verifyDeployment to check the actual deployment.
  console.log(
    `${entry.modelId} advertises attestation support: ${entry.metadata.attestationSupported}`,
  );
}

await main();
