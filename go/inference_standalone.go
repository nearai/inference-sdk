package nearai

import "context"

func (o ChatCompletionOptions) standalone() (*inference, error) {
	return newStandalone(InferenceOptions{
		ClientOptions: o.ClientOptions, MaxRetries: o.MaxRetries, SigningAlgo: o.SigningAlgo,
		E2EE: o.E2EE, E2EEVersion: o.E2EEVersion, ModelKeyMode: o.ModelKeyMode,
	}, o.ModelKey, o.Receipt)
}

func (o EmbeddingOptions) standalone() (*inference, error) {
	return newStandalone(InferenceOptions{
		ClientOptions: o.ClientOptions, MaxRetries: o.MaxRetries, SigningAlgo: o.SigningAlgo, E2EE: o.E2EE,
	}, o.ModelKey, o.Receipt)
}

func (o ResponseOptions) standalone() (*inference, error) {
	return newStandalone(InferenceOptions{ClientOptions: o.ClientOptions, MaxRetries: o.MaxRetries, SigningAlgo: o.SigningAlgo}, o.ModelKey, o.Receipt)
}

func (o MessageOptions) standalone() (*inference, error) {
	return newStandalone(InferenceOptions{ClientOptions: o.ClientOptions, MaxRetries: o.MaxRetries, SigningAlgo: o.SigningAlgo}, nil, o.Receipt)
}

// Standalone calls borrow the caller's transport and have no session or cache.
func newStandalone(o InferenceOptions, modelKey *ModelKey, receipt *ResponseReceipt) (*inference, error) {
	if o.MaxRetries < 0 {
		return nil, detail("api.invalid_input", "field", "MaxRetries")
	}
	if modelKey != nil {
		if o.SigningAlgo != "" && o.SigningAlgo != modelKey.SigningAlgo {
			return nil, invalidOption("SigningAlgo", "unsupported_value")
		}
		o.SigningAlgo = modelKey.SigningAlgo
		mode, err := modelKey.resolveMode(o.ModelKeyMode)
		if err != nil {
			return nil, err
		}
		o.ModelKeyMode = mode
	}
	if o.SigningAlgo != "" && o.SigningAlgo.addressSize() == 0 {
		return nil, invalidOption("SigningAlgo", "unsupported_value")
	}
	if err := o.validateEncryption(); err != nil {
		return nil, err
	}
	if o.E2EE && modelKey == nil {
		err := invalidOption("ModelKey", "unsupported_value")
		err.Details["expected"] = "a model key for E2EE"
		return nil, err
	}

	if modelKey != nil {
		key, err := canonicalModelKey(*modelKey)
		if err != nil {
			return nil, failure("e2ee.model_public_key_invalid", err)
		}
		modelKey = &key
	}
	api, err := newCloudAPI(o.ClientOptions)
	if err != nil {
		return nil, err
	}
	if receipt != nil {
		if err := receipt.claim(); err != nil {
			return nil, err
		}
	}
	fixed := standaloneTarget(api, modelKey, receipt)
	return &inference{
		options:      o,
		api:          api,
		ctx:          context.Background(),
		startRequest: func() selectTarget { return fixed },
	}, nil
}

func standaloneTarget(api *cloudAPI, key *ModelKey, receipt *ResponseReceipt) selectTarget {
	return func(_ context.Context, _ string, plan inferencePlan) (inferenceTarget, error) {
		target := inferenceTarget{roundTrip: api.transport().RoundTrip}
		if plan.pinModelKey {
			target.modelKey = key
		}
		if receipt != nil {
			target.record = func(id string, record *responseRecord) error {
				return receipt.store(id, record.responseCapture)
			}
		}
		return target, nil
	}
}
