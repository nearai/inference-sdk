package main

import (
	"context"
	"fmt"
	"log"
	"os"

	nearai "github.com/nearai/inference-sdk/go"
)

func main() {
	ctx := context.Background()
	cloud := nearai.ClientOptions{BaseURL: os.Getenv("NEARAI_BASE_URL")}
	available, err := nearai.ListModels(ctx, cloud)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Available models: %d\n", len(available.Data))

	page, err := nearai.ListModelCatalog(ctx, cloud, nearai.ModelCatalogQuery{Limit: new(5), Offset: new(0)})
	if err != nil {
		log.Fatal(err)
	}
	for _, entry := range page.Models {
		fmt.Printf("%s (%s)\n", entry.ModelID, entry.Metadata.ProviderType)
	}

	model := os.Getenv("NEARAI_MODEL")
	if model == "" {
		model = "z-ai/glm-5.3-flash"
	}
	entry, err := nearai.RetrieveModel(ctx, model, cloud)
	if err != nil {
		log.Fatal(err)
	}
	// Catalog flags describe capabilities. Use VerifyDeployment to check the actual deployment.
	fmt.Printf("%s advertises attestation support: %t\n", entry.ModelID, entry.Metadata.AttestationSupported)
}
