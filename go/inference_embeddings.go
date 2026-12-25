package nearai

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
