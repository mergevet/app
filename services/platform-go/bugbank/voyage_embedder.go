package bugbank

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultVoyageBaseURL            = "https://ai.mongodb.com/v1"
	DefaultVoyageEmbedModel         = "voyage-code-4"
	DefaultVoyageRerankModel        = "rerank-3-lite"
	DefaultVoyageEmbedTimeoutMs     = 6000
	MinVoyageEmbedTimeout           = 200 * time.Millisecond
	MaxVoyageEmbedTimeout           = 120 * time.Second
	DefaultVoyageRerankTimeoutMs    = 15000
	DefaultVoyageEmbedMinSim        = 0.45
	DefaultVoyageEmbedTopK          = 50
	DefaultVoyageEmbedBatchSize     = 64
	DefaultVoyageRerankMaxCand      = 50
	DefaultVoyageRerankMinScore     = 0.05
	maxVoyageEmbedResponseBytes     = 32 * 1024 * 1024
	maxVoyageRerankResponseBytes    = 4 * 1024 * 1024
	maxVoyageRerankInstructionRunes = 500
	ListPriceVoyageEmbedCode4Per1M  = 0.12
	ListPriceVoyageEmbedCode3Per1M  = 0.18
	ListPriceVoyageRerankLitePer1M  = 0.02
	SourceVoyageEmbed               = "voyage-embed"
	SourceVoyageEmbedHybrid         = "voyage-embed+hybrid"
	SourceVoyageEmbedRerank         = "voyage-embed+rerank"
)

// VoyageEmbedConfig configures the optional Voyage embedding (+ rerank) retrieval
// layer. Enabled defaults to false; when disabled retrieval uses local or 0G
// paths unchanged. The API key is only ever read from a mode-0600 regular file.
type VoyageEmbedConfig struct {
	Enabled             bool
	BaseURL             string
	Model               string
	APIKeyFile          string
	IndexPath           string
	Timeout             time.Duration
	MinSimilarity       float64
	TopK                int
	BatchSize           int
	RerankEnabled       bool
	RerankModel         string
	RerankTimeout       time.Duration
	RerankMaxCandidates int
	RerankMinScore      float64
	RerankInstruction   string
	RerankDocFormat     string
	RerankHybridWeight  float64
	// LocalGuardTopN, when > 0, keeps only Voyage candidates that also rank in
	// the local 0G embedding top-N (local guard, lever c/g).
	LocalGuardTopN int
}

// VoyageEmbedConfigFromEnv parses Voyage retrieval settings from env.
// Feature flag VERIFORGE_BUGBANK_VOYAGE_ENABLED (alias
// VERIFORGE_BUGBANK_VOYAGE_EMBED_ENABLED) defaults to false, and
// VERIFORGE_BUGBANK_VOYAGE_RERANK_ENABLED defaults to false.
func VoyageEmbedConfigFromEnv(getenv func(string) string) VoyageEmbedConfig {
	if getenv == nil {
		getenv = os.Getenv
	}
	keyFile := strings.TrimSpace(getenv("VERIFORGE_BUGBANK_VOYAGE_API_KEY_FILE"))
	if keyFile == "" {
		keyFile = strings.TrimSpace(getenv("MERGEVET_VOYAGE_API_KEY_FILE"))
	}
	cfg := VoyageEmbedConfig{
		Enabled:             parseBoolFlag(getenv("VERIFORGE_BUGBANK_VOYAGE_ENABLED")) || parseBoolFlag(getenv("VERIFORGE_BUGBANK_VOYAGE_EMBED_ENABLED")),
		BaseURL:             strings.TrimRight(strings.TrimSpace(getenv("VERIFORGE_BUGBANK_VOYAGE_BASE_URL")), "/"),
		Model:               strings.TrimSpace(getenv("VERIFORGE_BUGBANK_VOYAGE_EMBED_MODEL")),
		APIKeyFile:          keyFile,
		IndexPath:           strings.TrimSpace(getenv("VERIFORGE_BUGBANK_VOYAGE_EMBED_INDEX_PATH")),
		Timeout:             DefaultVoyageEmbedTimeoutMs * time.Millisecond,
		MinSimilarity:       DefaultVoyageEmbedMinSim,
		TopK:                DefaultVoyageEmbedTopK,
		BatchSize:           DefaultVoyageEmbedBatchSize,
		RerankEnabled:       parseBoolFlag(getenv("VERIFORGE_BUGBANK_VOYAGE_RERANK_ENABLED")),
		RerankModel:         strings.TrimSpace(getenv("VERIFORGE_BUGBANK_VOYAGE_RERANK_MODEL")),
		RerankTimeout:       DefaultVoyageRerankTimeoutMs * time.Millisecond,
		RerankMaxCandidates: DefaultVoyageRerankMaxCand,
		RerankMinScore:      DefaultVoyageRerankMinScore,
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultVoyageBaseURL
	}
	if cfg.Model == "" {
		cfg.Model = DefaultVoyageEmbedModel
	}
	if cfg.RerankModel == "" {
		cfg.RerankModel = DefaultVoyageRerankModel
	}
	if raw := strings.TrimSpace(getenv("VERIFORGE_BUGBANK_VOYAGE_EMBED_TIMEOUT_MS")); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms >= int(MinVoyageEmbedTimeout/time.Millisecond) && ms <= int(MaxVoyageEmbedTimeout/time.Millisecond) {
			cfg.Timeout = time.Duration(ms) * time.Millisecond
		}
	}
	if raw := strings.TrimSpace(getenv("VERIFORGE_BUGBANK_VOYAGE_EMBED_MIN_SIM")); raw != "" {
		if v, err := strconv.ParseFloat(raw, 64); err == nil && !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0 && v <= 1 {
			cfg.MinSimilarity = v
		}
	}
	if raw := strings.TrimSpace(getenv("VERIFORGE_BUGBANK_VOYAGE_EMBED_TOP_K")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= 200 {
			cfg.TopK = n
		}
	}
	if raw := strings.TrimSpace(getenv("VERIFORGE_BUGBANK_VOYAGE_EMBED_BATCH_SIZE")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= 256 {
			cfg.BatchSize = n
		}
	}
	if raw := strings.TrimSpace(getenv("VERIFORGE_BUGBANK_VOYAGE_RERANK_TIMEOUT_MS")); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms >= 200 && ms <= 120000 {
			cfg.RerankTimeout = time.Duration(ms) * time.Millisecond
		}
	}
	if raw := strings.TrimSpace(getenv("VERIFORGE_BUGBANK_VOYAGE_RERANK_MAX_CANDIDATES")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= 100 {
			cfg.RerankMaxCandidates = n
		}
	}
	if raw := strings.TrimSpace(getenv("VERIFORGE_BUGBANK_VOYAGE_RERANK_MIN_SCORE")); raw != "" {
		if v, err := strconv.ParseFloat(raw, 64); err == nil && !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= 1 {
			cfg.RerankMinScore = v
		}
	}
	// Voyage rerank-3 instructions are not a request field on this endpoint
	// (HTTP 400); per Voyage docs they are prepended to the query as
	// "<instructions>\nQuery: <query>". Empty keeps the plain query.
	if raw := strings.TrimSpace(getenv("VERIFORGE_BUGBANK_VOYAGE_LOCAL_GUARD_TOP_N")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= 50 {
			cfg.LocalGuardTopN = n
		}
	}
	cfg.RerankInstruction = strings.TrimSpace(getenv("VERIFORGE_BUGBANK_VOYAGE_RERANK_INSTRUCTION"))
	if runes := []rune(cfg.RerankInstruction); len(runes) > maxVoyageRerankInstructionRunes {
		cfg.RerankInstruction = strings.TrimSpace(string(runes[:maxVoyageRerankInstructionRunes]))
	}
	switch strings.ToLower(strings.TrimSpace(getenv("VERIFORGE_BUGBANK_VOYAGE_RERANK_DOC_FORMAT"))) {
	case "mechanism":
		cfg.RerankDocFormat = "mechanism"
	case "mechanism_trap":
		cfg.RerankDocFormat = "mechanism_trap"
	default:
		cfg.RerankDocFormat = ""
	}
	if raw := strings.TrimSpace(getenv("VERIFORGE_BUGBANK_VOYAGE_RERANK_HYBRID_WEIGHT")); raw != "" {
		if v, err := strconv.ParseFloat(raw, 64); err == nil && !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0 && v <= 1 {
			cfg.RerankHybridWeight = v
		}
	}
	return cfg
}

// ResolveVoyageIndexPath returns the configured .vfidx path or derives the
// default path under <datasetDir>/bugbank-index/<safeModel>.vfidx.
func ResolveVoyageIndexPath(cfg VoyageEmbedConfig, datasetDir string) string {
	if p := strings.TrimSpace(cfg.IndexPath); p != "" {
		return p
	}
	datasetDir = strings.TrimSpace(datasetDir)
	if datasetDir == "" {
		return ""
	}
	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = DefaultVoyageEmbedModel
	}
	safeModel := strings.NewReplacer("/", "_", "\\", "_", "..", "_").Replace(model)
	return filepath.Join(datasetDir, "bugbank-index", safeModel+".vfidx")
}

// ResolveVoyageAPIKeyFromFile loads the Voyage API key from a regular,
// non-symlink file whose permissions are exactly 0600. It fails closed on any
// other mode, symlink, non-regular file, empty file, or read error. The key is
// never included in returned errors.
func ResolveVoyageAPIKeyFromFile(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", errors.New("voyage api key file path is empty")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("stat voyage api key file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("voyage api key file must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("voyage api key file must be a regular file")
	}
	if info.Mode().Perm() != 0o600 {
		return "", fmt.Errorf("voyage api key file permissions %04o are unsafe; mode 0600 is required", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read voyage api key file: %w", err)
	}
	key := strings.TrimSpace(string(raw))
	if key == "" {
		return "", errors.New("voyage api key file is empty")
	}
	return key, nil
}

// VoyageEmbedListPricePer1M returns the verified list price (USD per 1M tokens)
// for a Voyage embedding model, defaulting to the highest published tier so an
// unknown model is never charged below list price.
func VoyageEmbedListPricePer1M(model string) float64 {
	switch strings.ToLower(strings.TrimSpace(model)) {
	case "voyage-4-lite":
		return 0.02
	case "voyage-4":
		return 0.06
	case "voyage-code-4", "voyage-4-large":
		return ListPriceVoyageEmbedCode4Per1M
	case "voyage-code-3", "voyage-3-large":
		return ListPriceVoyageEmbedCode3Per1M
	default:
		return ListPriceVoyageEmbedCode3Per1M
	}
}

// EstimateVoyageEmbedCostUSD calculates list-price USD cost for tokenCount tokens.
func EstimateVoyageEmbedCostUSD(model string, tokenCount int) float64 {
	if tokenCount <= 0 {
		return 0
	}
	return (float64(tokenCount) / 1_000_000.0) * VoyageEmbedListPricePer1M(model)
}

// VoyageRerankListPricePer1M returns the verified list price (USD per 1M tokens)
// for a Voyage reranker model, defaulting conservatively to the rerank-3 tier.
func VoyageRerankListPricePer1M(model string) float64 {
	switch strings.ToLower(strings.TrimSpace(model)) {
	case "rerank-3-lite":
		return ListPriceVoyageRerankLitePer1M
	default:
		return 0.05
	}
}

// EstimateVoyageRerankCostUSD calculates list-price USD cost for tokenCount
// processed tokens as reported by the Voyage rerank endpoint.
func EstimateVoyageRerankCostUSD(model string, tokenCount int) float64 {
	if tokenCount <= 0 {
		return 0
	}
	return (float64(tokenCount) / 1_000_000.0) * VoyageRerankListPricePer1M(model)
}

// VoyageEmbeddingClient calls the Voyage-format /embeddings endpoint (as
// exposed by the MongoDB AI gateway) with strict timeouts, list-price cost
// guarding, and secret-safe error handling.
type VoyageEmbeddingClient struct {
	baseURL    string
	model      string
	apiKey     string
	timeout    time.Duration
	httpClient *http.Client
	costGuard  *CostGuard
}

// NewVoyageEmbeddingClient creates a VoyageEmbeddingClient. The API key is read
// only from cfg.APIKeyFile (mode 0600); no environment fallback exists.
func NewVoyageEmbeddingClient(cfg VoyageEmbedConfig, costGuard *CostGuard, httpClient *http.Client) (*VoyageEmbeddingClient, error) {
	apiKey, err := ResolveVoyageAPIKeyFromFile(cfg.APIKeyFile)
	if err != nil {
		return nil, err
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultVoyageBaseURL
	}
	parsedURL, err := url.Parse(baseURL)
	if err != nil || !strings.EqualFold(parsedURL.Scheme, "https") || strings.TrimSpace(parsedURL.Host) == "" {
		return nil, errors.New("voyage base URL must be a valid https:// origin")
	}
	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = DefaultVoyageEmbedModel
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultVoyageEmbedTimeoutMs * time.Millisecond
	}
	safeClient := &http.Client{Timeout: timeout + 2*time.Second}
	if httpClient != nil {
		copied := *httpClient
		safeClient = &copied
	}
	// Never follow redirects for credentialed POST requests so the Bearer key
	// and code excerpts cannot be replayed to another origin or downgraded.
	safeClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &VoyageEmbeddingClient{
		baseURL:    baseURL,
		model:      model,
		apiKey:     apiKey,
		timeout:    timeout,
		httpClient: safeClient,
		costGuard:  costGuard,
	}, nil
}

// Model implements QueryEmbedder.
func (c *VoyageEmbeddingClient) Model() string {
	if c == nil {
		return ""
	}
	return c.model
}

type voyageEmbedAPIRequest struct {
	Model     string   `json:"model"`
	Input     []string `json:"input"`
	InputType string   `json:"input_type,omitempty"`
}

type voyageEmbedAPIResponse struct {
	Data []struct {
		Index     int       `json:"index"`
		Embedding []float32 `json:"embedding"`
	} `json:"data"`
	Usage struct {
		TotalTokens int `json:"total_tokens"`
	} `json:"usage"`
}

// EmbedQuery embeds a single minimized query text and returns its normalized
// vector and token count. The bug-bank minimized query is a code snippet, and
// Voyage's guidance for code queries is to embed both sides with
// input_type=document (query mode is tuned for natural-language queries and
// scores code-shaped queries ~5x lower in cosine space).
func (c *VoyageEmbeddingClient) EmbedQuery(ctx context.Context, text string) ([]float32, int, error) {
	if strings.TrimSpace(text) == "" {
		return nil, 0, errors.New("voyage embedding query text is empty")
	}
	vecs, tokens, err := c.embed(ctx, []string{text}, "document")
	if err != nil {
		return nil, 0, err
	}
	if len(vecs) != 1 {
		return nil, 0, fmt.Errorf("expected 1 embedding vector, got %d", len(vecs))
	}
	return vecs[0], tokens, nil
}

// EmbedBatch embeds a batch of documents with input_type=document. It is used
// to build the offline index and records token cost in the ledger.
func (c *VoyageEmbeddingClient) EmbedBatch(ctx context.Context, texts []string) ([][]float32, int, error) {
	return c.embed(ctx, texts, "document")
}

func (c *VoyageEmbeddingClient) embed(ctx context.Context, texts []string, inputType string) ([][]float32, int, error) {
	if c == nil {
		return nil, 0, errors.New("voyage embedding client is nil")
	}
	if len(texts) == 0 {
		return nil, 0, nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	estTokens := 0
	upperBoundTokens := 0
	for _, t := range texts {
		est := EstimateTokens(t)
		estTokens += est
		ub := len(t) + 16
		if est*3 > ub {
			ub = est * 3
		}
		upperBoundTokens += ub
	}
	upperBoundCost := EstimateVoyageEmbedCostUSD(c.model, upperBoundTokens)
	var reservation *BudgetReservation
	if c.costGuard != nil {
		type reserveOutcome struct {
			res *BudgetReservation
			ok  bool
		}
		ch := make(chan reserveOutcome, 1)
		go func() {
			r, ok := c.costGuard.Reserve(SourceVoyageEmbed, upperBoundCost)
			ch <- reserveOutcome{res: r, ok: ok}
		}()
		select {
		case out := <-ch:
			if !out.ok {
				return nil, 0, errors.New("voyage embedding blocked by monthly cost guard cap")
			}
			reservation = out.res
		case <-reqCtx.Done():
			go func() {
				if out := <-ch; out.ok {
					out.res.Release()
				}
			}()
			return nil, 0, fmt.Errorf("voyage embedding budget admission timed out: %w", reqCtx.Err())
		}
	}

	settleBounded := func(costUSD float64) {
		if reservation == nil {
			return
		}
		done := make(chan struct{})
		go func() {
			reservation.Settle(costUSD)
			close(done)
		}()
		select {
		case <-done:
		case <-reqCtx.Done():
		}
	}
	releaseBounded := func() {
		if reservation == nil {
			return
		}
		done := make(chan struct{})
		go func() {
			reservation.Release()
			close(done)
		}()
		select {
		case <-done:
		case <-reqCtx.Done():
		}
	}

	bodyBytes, err := json.Marshal(voyageEmbedAPIRequest{
		Model:     c.model,
		Input:     texts,
		InputType: inputType,
	})
	if err != nil {
		releaseBounded()
		return nil, 0, fmt.Errorf("encode voyage embedding request: %w", err)
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.baseURL+"/embeddings", bytes.NewReader(bodyBytes))
	if err != nil {
		releaseBounded()
		return nil, 0, fmt.Errorf("build voyage embedding request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		settleBounded(EstimateVoyageEmbedCostUSD(c.model, estTokens))
		return nil, 0, fmt.Errorf("voyage embedding request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		releaseBounded()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, 0, fmt.Errorf("voyage embedding endpoint returned disallowed redirect HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized ||
			resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound ||
			resp.StatusCode == http.StatusTooManyRequests {
			releaseBounded()
		} else {
			settleBounded(EstimateVoyageEmbedCostUSD(c.model, estTokens))
		}
		return nil, 0, fmt.Errorf("voyage embedding endpoint returned HTTP %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxVoyageEmbedResponseBytes+1))
	if err != nil {
		settleBounded(EstimateVoyageEmbedCostUSD(c.model, estTokens))
		return nil, 0, fmt.Errorf("read voyage embedding response: %w", err)
	}
	if len(raw) > maxVoyageEmbedResponseBytes {
		settleBounded(EstimateVoyageEmbedCostUSD(c.model, estTokens))
		return nil, 0, errors.New("voyage embedding response exceeded size limit")
	}

	var parsed voyageEmbedAPIResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		settleBounded(EstimateVoyageEmbedCostUSD(c.model, estTokens))
		return nil, 0, fmt.Errorf("decode voyage embedding response: %w", err)
	}
	usedTokens := parsed.Usage.TotalTokens
	if usedTokens <= 0 {
		usedTokens = estTokens
	}
	reportedCost := EstimateVoyageEmbedCostUSD(c.model, usedTokens)

	if len(parsed.Data) != len(texts) {
		settleBounded(reportedCost)
		return nil, 0, fmt.Errorf("voyage embedding returned %d vectors for %d inputs", len(parsed.Data), len(texts))
	}

	ordered := make([][]float32, len(texts))
	for _, item := range parsed.Data {
		if item.Index < 0 || item.Index >= len(texts) {
			settleBounded(reportedCost)
			return nil, 0, fmt.Errorf("voyage embedding returned out-of-range index %d", item.Index)
		}
		if ordered[item.Index] != nil {
			settleBounded(reportedCost)
			return nil, 0, fmt.Errorf("voyage embedding returned duplicate index %d", item.Index)
		}
		normed, err := validateAndNormalizeVector(item.Embedding)
		if err != nil {
			settleBounded(reportedCost)
			return nil, 0, fmt.Errorf("voyage embedding vector %d invalid: %w", item.Index, err)
		}
		ordered[item.Index] = normed
	}

	dim := len(ordered[0])
	for i, v := range ordered {
		if len(v) != dim {
			settleBounded(reportedCost)
			return nil, 0, fmt.Errorf("voyage embedding vector %d dim %d != %d", i, len(v), dim)
		}
	}

	settleBounded(reportedCost)
	return ordered, usedTokens, nil
}

// FormatMechanismRerankDocument orders a candidate's mechanism fields first
// (cause, trigger, missing guard) so the cross-encoder scores the defect
// mechanism rather than the class slug wording.
func FormatMechanismRerankDocument(e RetrievedEntry) string {
	var b strings.Builder
	if e.Hint.RootCause != "" {
		b.WriteString("cause: ")
		b.WriteString(e.Hint.RootCause)
	}
	if e.Hint.Trigger != "" {
		if b.Len() > 0 {
			b.WriteString(" | ")
		}
		b.WriteString("trigger: ")
		b.WriteString(e.Hint.Trigger)
	}
	if e.Hint.GuardMissing != "" {
		if b.Len() > 0 {
			b.WriteString(" | ")
		}
		b.WriteString("missing guard: ")
		b.WriteString(e.Hint.GuardMissing)
	}
	if b.Len() == 0 {
		return FormatRerankDocument(e)
	}
	out := collapseWhitespace(b.String())
	if runes := []rune(out); len(runes) > MaxRerankDocRunes {
		return string(runes[:MaxRerankDocRunes])
	}
	return out
}

// FormatMechanismTrapRerankDocument extends FormatMechanismRerankDocument with
// the entry's trap note so the cross-encoder can rank down patterns whose trap
// condition (explicitly safe or intentional behavior) matches the code.
func FormatMechanismTrapRerankDocument(e RetrievedEntry) string {
	base := FormatMechanismRerankDocument(e)
	if e.Hint.Trap == "" {
		return base
	}
	out := collapseWhitespace(base + " | not a bug when: " + e.Hint.Trap)
	if runes := []rune(out); len(runes) > MaxRerankDocRunes {
		return string(runes[:MaxRerankDocRunes])
	}
	return out
}

// VoyageReranker implements Reranker against the Voyage-format /rerank
// endpoint (response key "data"). It fails open via error return so the
// retriever keeps upstream recall order on error, timeout, or 429.
type VoyageReranker struct {
	endpointURL string
	model       string
	apiKey      string
	instruction string
	timeout     time.Duration
	httpClient  *http.Client
	costGuard   *CostGuard
}

// NewVoyageReranker creates a VoyageReranker using the same strict mode-0600
// key file and https-origin checks as the embedding client.
func NewVoyageReranker(cfg VoyageEmbedConfig, costGuard *CostGuard, httpClient *http.Client) (*VoyageReranker, error) {
	apiKey, err := ResolveVoyageAPIKeyFromFile(cfg.APIKeyFile)
	if err != nil {
		return nil, err
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultVoyageBaseURL
	}
	parsedURL, err := url.Parse(baseURL)
	if err != nil || !strings.EqualFold(parsedURL.Scheme, "https") || strings.TrimSpace(parsedURL.Host) == "" {
		return nil, errors.New("voyage base URL must be a valid https:// origin")
	}
	model := strings.TrimSpace(cfg.RerankModel)
	if model == "" {
		model = DefaultVoyageRerankModel
	}
	timeout := cfg.RerankTimeout
	if timeout <= 0 {
		timeout = DefaultVoyageRerankTimeoutMs * time.Millisecond
	}
	safeClient := &http.Client{Timeout: timeout + 2*time.Second}
	if httpClient != nil {
		copied := *httpClient
		safeClient = &copied
	}
	safeClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &VoyageReranker{
		endpointURL: baseURL + "/rerank",
		model:       model,
		apiKey:      apiKey,
		instruction: strings.TrimSpace(cfg.RerankInstruction),
		timeout:     timeout,
		httpClient:  safeClient,
		costGuard:   costGuard,
	}, nil
}

// Name implements Reranker.
func (r *VoyageReranker) Name() string {
	if r == nil {
		return ""
	}
	return r.model
}

type voyageRerankAPIRequest struct {
	Model     string   `json:"model"`
	Query     string   `json:"query"`
	Documents []string `json:"documents"`
	TopK      int      `json:"top_k,omitempty"`
}

type voyageRerankAPIResponse struct {
	Data []struct {
		Index          *int     `json:"index"`
		RelevanceScore *float64 `json:"relevance_score"`
	} `json:"data"`
	Usage struct {
		TotalTokens int `json:"total_tokens"`
	} `json:"usage"`
}

// Rerank scores docs against query and returns scores sorted descending.
func (r *VoyageReranker) Rerank(ctx context.Context, query string, docs []RerankDocument, topN int) ([]RerankScore, error) {
	if r == nil {
		return nil, errors.New("voyage reranker is nil")
	}
	if strings.TrimSpace(query) == "" {
		return nil, errors.New("rerank query is empty")
	}
	if runes := []rune(query); len(runes) > MaxRerankQueryRunes {
		query = string(runes[:MaxRerankQueryRunes])
	}
	if r.instruction != "" {
		query = r.instruction + "\nQuery: " + query
	}
	if len(docs) == 0 {
		return nil, nil
	}
	if topN <= 0 || topN > len(docs) {
		topN = len(docs)
	}
	docTexts := make([]string, len(docs))
	for i, d := range docs {
		docTexts[i] = d.Text
	}

	reqCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	// Conservative per-request upper bound: query tokens counted once per doc
	// plus document tokens.
	estTokens := EstimateTokens(query)*len(docs) + len(query)*len(docs)
	for _, d := range docTexts {
		estTokens += EstimateTokens(d)
	}
	var reservation *BudgetReservation
	if r.costGuard != nil {
		if res, ok := r.costGuard.Reserve(SourceVoyageEmbedRerank, EstimateVoyageRerankCostUSD(r.model, estTokens)); ok {
			reservation = res
		} else {
			return nil, errors.New("voyage rerank blocked by monthly cost guard cap")
		}
	}
	settle := func(costUSD float64) {
		if reservation != nil {
			reservation.Settle(costUSD)
		}
	}
	release := func() {
		if reservation != nil {
			reservation.Release()
		}
	}

	bodyBytes, err := json.Marshal(voyageRerankAPIRequest{
		Model:     r.model,
		Query:     query,
		Documents: docTexts,
		TopK:      topN,
	})
	if err != nil {
		release()
		return nil, fmt.Errorf("encode voyage rerank request: %w", err)
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, r.endpointURL, bytes.NewReader(bodyBytes))
	if err != nil {
		release()
		return nil, fmt.Errorf("build voyage rerank request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.apiKey)

	resp, err := r.httpClient.Do(req)
	if err != nil {
		settle(EstimateVoyageRerankCostUSD(r.model, estTokens))
		return nil, fmt.Errorf("voyage rerank request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		release()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("voyage rerank endpoint returned disallowed redirect HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized ||
			resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound ||
			resp.StatusCode == http.StatusTooManyRequests {
			release()
		} else {
			settle(EstimateVoyageRerankCostUSD(r.model, estTokens))
		}
		return nil, fmt.Errorf("voyage rerank endpoint returned HTTP %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxVoyageRerankResponseBytes+1))
	if err != nil {
		settle(EstimateVoyageRerankCostUSD(r.model, estTokens))
		return nil, fmt.Errorf("read voyage rerank response: %w", err)
	}
	if len(raw) > maxVoyageRerankResponseBytes {
		settle(EstimateVoyageRerankCostUSD(r.model, estTokens))
		return nil, errors.New("voyage rerank response exceeded size limit")
	}

	var parsed voyageRerankAPIResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		settle(EstimateVoyageRerankCostUSD(r.model, estTokens))
		return nil, fmt.Errorf("decode voyage rerank response: %w", err)
	}
	usedTokens := parsed.Usage.TotalTokens
	if usedTokens <= 0 {
		usedTokens = estTokens
	}
	settle(EstimateVoyageRerankCostUSD(r.model, usedTokens))
	if len(parsed.Data) == 0 {
		return nil, errors.New("voyage rerank response returned zero results")
	}

	seen := make(map[int]bool, len(parsed.Data))
	scores := make([]RerankScore, 0, len(parsed.Data))
	for _, item := range parsed.Data {
		if item.Index == nil || item.RelevanceScore == nil {
			return nil, errors.New("voyage rerank result missing required index or relevance_score")
		}
		idx := *item.Index
		sc := *item.RelevanceScore
		if idx < 0 || idx >= len(docs) {
			return nil, fmt.Errorf("voyage rerank returned out-of-range index %d", idx)
		}
		if seen[idx] {
			return nil, fmt.Errorf("voyage rerank returned duplicate index %d", idx)
		}
		if math.IsNaN(sc) || math.IsInf(sc, 0) {
			return nil, fmt.Errorf("voyage rerank returned non-finite score for index %d", idx)
		}
		seen[idx] = true
		scores = append(scores, RerankScore{ID: docs[idx].ID, Score: sc})
	}
	sort.SliceStable(scores, func(i, j int) bool { return scores[i].Score > scores[j].Score })
	if len(scores) > topN {
		scores = scores[:topN]
	}
	return scores, nil
}
