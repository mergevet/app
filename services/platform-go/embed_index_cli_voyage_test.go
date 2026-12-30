package main

import (
	"testing"
	"time"

	"github.com/sieralabs/veriforge/services/platform-go/bugbank"
)

func TestApplyVoyageBuildEmbedDefaultsHonorsExplicitFlags(t *testing.T) {
	cfg := bugbank.VoyageEmbedConfig{
		Model:      "voyage-code-4",
		BaseURL:    "https://ai.mongodb.com/v1",
		APIKeyFile: "/tmp/voyage-key",
		BatchSize:  32,
		Timeout:    6000 * time.Millisecond,
		IndexPath:  "/data/voyage/voyage-code-4.vfidx",
	}

	model, baseURL, apiKeyFile, outputPath := "zero-g-model", "https://0g.example", "/tmp/zero-key", "/data/0g/0g.vfidx"
	batchSize, timeoutMs := 128, 90000
	applyVoyageBuildEmbedDefaults(cfg, map[string]bool{}, &model, &baseURL, &apiKeyFile, &outputPath, &batchSize, &timeoutMs)
	if model != cfg.Model || baseURL != cfg.BaseURL || apiKeyFile != cfg.APIKeyFile {
		t.Fatalf("voyage defaults not applied: model=%q baseURL=%q key=%q", model, baseURL, apiKeyFile)
	}
	if batchSize != 32 || timeoutMs != 6000 {
		t.Fatalf("voyage batch/timeout defaults not applied: batch=%d timeout=%d", batchSize, timeoutMs)
	}
	if outputPath != cfg.IndexPath {
		t.Fatalf("voyage index path default = %q, want %q", outputPath, cfg.IndexPath)
	}

	model, baseURL, apiKeyFile, outputPath = "explicit-model", "https://explicit.example", "/tmp/explicit-key", "/tmp/explicit.vfidx"
	batchSize, timeoutMs = 8, 1500
	explicit := map[string]bool{"model": true, "base-url": true, "api-key-file": true, "batch-size": true, "timeout-ms": true, "output": true}
	applyVoyageBuildEmbedDefaults(cfg, explicit, &model, &baseURL, &apiKeyFile, &outputPath, &batchSize, &timeoutMs)
	if model != "explicit-model" || baseURL != "https://explicit.example" || apiKeyFile != "/tmp/explicit-key" {
		t.Fatalf("explicit flags overwritten: model=%q baseURL=%q key=%q", model, baseURL, apiKeyFile)
	}
	if batchSize != 8 || timeoutMs != 1500 || outputPath != "/tmp/explicit.vfidx" {
		t.Fatalf("explicit batch/timeout/output overwritten: batch=%d timeout=%d output=%q", batchSize, timeoutMs, outputPath)
	}
}

func TestValidateBuildEmbedTimeoutMsRanges(t *testing.T) {
	cases := []struct {
		name     string
		provider string
		explicit bool
		ms       int
		wantErr  bool
	}{
		{"voyage imported min", "voyage", false, 200, false},
		{"voyage imported max", "voyage", false, 120000, false},
		{"voyage imported below", "voyage", false, 199, true},
		{"voyage imported above", "voyage", false, 120001, true},
		{"voyage explicit below cli range", "voyage", true, 500, true},
		{"voyage explicit in cli range", "voyage", true, 1000, false},
		{"0g below", "0g", false, 999, true},
		{"0g min", "0g", false, 1000, false},
		{"0g max", "0g", false, 180000, false},
		{"0g above", "0g", false, 180001, true},
	}
	for _, tc := range cases {
		err := validateBuildEmbedTimeoutMs(tc.provider, tc.explicit, tc.ms)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: validateBuildEmbedTimeoutMs(%q, %v, %d) err=%v, wantErr=%v", tc.name, tc.provider, tc.explicit, tc.ms, err, tc.wantErr)
		}
	}
}
