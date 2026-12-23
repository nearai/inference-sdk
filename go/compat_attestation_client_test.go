package nearai

import "testing"

func TestLegacyMetadataReadsOnlyAttestationCapabilities(t *testing.T) {
	cloud := newFakeCloud(t)
	cloud.tee = true
	c, _ := fakeClient(t, cloud, nil)
	legacy, err := NewAttestationClient(c.options.ClientOptions)
	if err != nil {
		t.Fatal(err)
	}
	got, err := legacy.FetchModelMetadata(t.Context(), "canonical/model")
	if err != nil || !SupportsNearModelAttestation(got) || got.ModelID != "canonical/model" || cloud.metadata.Load() != 1 {
		t.Fatalf("legacy metadata: %+v, %v", got, err)
	}
}
