package nearai

// Deprecated: Use ModelVerificationOptions for models and GatewayVerificationOptions for the Gateway.
type VerificationOptions = ModelVerificationOptions

// Deprecated: Use ModelVerificationPolicy for models and GatewayVerificationPolicy for the Gateway.
type AttestationPolicy = ModelVerificationPolicy

// Deprecated: Use IntelCPUVerifier.
type QuoteVerifier = IntelCPUVerifier

// Deprecated: Use NVIDIAGPUVerifier.
type GPUEvidenceVerifier = NVIDIAGPUVerifier

// Deprecated: Use DefaultNVIDIAGPUVerifierOptions.
type GPUVerifierOptions = DefaultNVIDIAGPUVerifierOptions

// Deprecated: Use CreateDefaultIntelCPUVerifier.
func CreateTDXQuoteVerifier(pccsURL string) QuoteVerifier {
	return CreateDefaultIntelCPUVerifier(pccsURL)
}

// Deprecated: Use CreateDefaultNVIDIAGPUVerifier.
func CreateGPUEvidenceVerifier(o GPUVerifierOptions) GPUEvidenceVerifier {
	return CreateDefaultNVIDIAGPUVerifier(o)
}

func (o GatewayVerificationOptions) configuredIntel() IntelCPUVerifier {
	if o.CPU.Intel != nil {
		return o.CPU.Intel
	}
	return o.QuoteVerifier
}

func (o *ModelVerificationOptions) applyLegacyVerifiers() {
	if o.CPU.Intel == nil {
		o.CPU.Intel = o.QuoteVerifier
	}
	if o.GPU.NVIDIA == nil {
		o.GPU.NVIDIA = o.GPUVerifier
	}
}
