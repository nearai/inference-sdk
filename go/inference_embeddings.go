package nearai

func validateEmbeddingRequest(body map[string]any, options InferenceOptions) error {
	if body["stream"] == true {
		return detail("api.invalid_input", "field", "stream")
	}
	if options.E2EE && (options.E2EEVersion == E2EEVersion3 || options.ModelKeyMode != "" && !options.SigningAlgo.isMLDSA()) {
		return detail("api.invalid_input", "resource", "embeddings")
	}
	return nil
}

func embeddingReceiptID(body map[string]any) (string, error) {
	// A list without an ID returns vectors but has no verifiable receipt.
	value, present := body["id"]
	if !present {
		return "", nil
	}
	id, ok := value.(string)
	if !ok || id == "" {
		return "", invalidEmbeddingResponse()
	}
	return id, nil
}

func invalidEmbeddingResponse() error {
	return detail("api.invalid_response", "path", "embeddings")
}
