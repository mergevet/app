package bugbank

import "testing"

func TestVoyageEmbedListPriceKnownModelsAndConservativeDefault(t *testing.T) {
	cases := map[string]float64{
		"voyage-4-lite":  0.02,
		"voyage-4":       0.06,
		"voyage-4-large": 0.12,
		"voyage-code-4":  0.12,
		"voyage-code-3":  0.18,
		"voyage-3-large": 0.18,
		"Voyage-Code-3":  0.18,
		"unknown-model":  0.18,
	}
	for model, want := range cases {
		if got := VoyageEmbedListPricePer1M(model); got != want {
			t.Errorf("VoyageEmbedListPricePer1M(%q) = %v, want %v", model, got, want)
		}
	}
	for _, model := range []string{"voyage-4-lite", "voyage-4", "voyage-4-large", "voyage-code-4", "voyage-code-3", "voyage-3-large"} {
		if got, want := EmbeddingListPricePer1M(model), VoyageEmbedListPricePer1M(model); got != want {
			t.Errorf("EmbeddingListPricePer1M(%q) = %v, want %v", model, got, want)
		}
	}
}
