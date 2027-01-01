package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Lockfile-hash cache for deterministic dependency staging.
//
// Re-staging the same repository commit (a confirm pass, a re-run, a second
// gate invocation on one job) repeats the same raw GitHub fetches for the
// target's dependency closure. This cache keeps the fetched dependency files
// in process memory under the repository commit and the SHA-256 of the
// repository's dependency lockfile(s) and manifests at that commit. Entries
// hold the raw repository content that a fresh fetch returns (never written to
// disk, bounded and TTL-expired) and are served through the ordinary masking
// path, so a cache hit stages exactly what a cold run stages. Lockfiles are
// re-fetched fresh for verification and are never served from the cache. A
// cached entry is reused only while the lockfile hash still matches the entry:
// a changed lockfile, a missing lockfile, an expired or corrupted entry, or an
// entry over the size bounds all fall back to the ordinary fetcher, so a cache
// problem can only cost a fetch and never stage content the lockfile does not
// describe. Missing modules are not cached and stay reported by name through
// the staging layer's missing map.
const (
	proofDepStageCacheKeyVersion   = "veriforge-poc-dep-stage-cache-v1"
	proofDepStageCacheMaxEntries   = 32
	proofDepStageCacheMaxBytes     = 4 << 20
	proofDepStageCacheMaxFiles     = proofDepStagingMaxFiles + 8
	proofDepStageCacheMaxFileBytes = proofDepStagingMaxFileChars * 4
	proofDepStageCacheTTL          = 10 * time.Minute
	proofDepStageCacheProbeTimeout = 3 * time.Second
	proofDepStageCacheMaxProbes    = 12
	proofDepStageCacheMaxProbeDirs = 5
)

// Dependency manifests and lockfiles probed per target language. Python
// probes its per-directory dependency manifests nearest-first and then the
// lockfiles beside the selected manifest and its ancestors; Node probes the
// lockfiles above package.json.
var (
	proofDepStagePythonMarkers   = []string{"requirements.txt", "pyproject.toml"}
	proofDepStagePythonLockfiles = []string{"poetry.lock", "uv.lock", "Pipfile.lock"}
	proofDepStageNodeLockfiles   = []string{"package-lock.json", "pnpm-lock.yaml", "yarn.lock"}
)

func proofDepStageCacheLanguage(filePath string) string {
	switch strings.ToLower(path.Ext(filePath)) {
	case ".py":
		return "python"
	case ".go":
		return "go"
	case ".rs":
		return "rust"
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx":
		return "node"
	}
	return ""
}

// proofDepStageLockfileDirs lists the target's own directory first, then its
// ancestors up to the repository root, so a monorepo module lockfile wins over
// a repository-root one.
func proofDepStageLockfileDirs(target string) []string {
	dir := path.Dir(strings.TrimPrefix(strings.TrimSpace(target), "./"))
	if dir == "" {
		dir = "."
	}
	dirs := make([]string, 0, proofDepStageCacheMaxProbeDirs)
	seen := make(map[string]bool, proofDepStageCacheMaxProbeDirs)
	for i := 0; i < proofDepStageCacheMaxProbeDirs; i++ {
		if seen[dir] {
			break
		}
		seen[dir] = true
		dirs = append(dirs, dir)
		if dir == "." {
			break
		}
		next := path.Dir(dir)
		if next == dir {
			break
		}
		dir = next
	}
	return dirs
}

// proofDepStageResolveLockfiles fetches the dependency lockfile, manifest or
// module marker that pins each target's dependencies and returns the fetched
// files together with their combined SHA-256. The probe count and time are
// bounded; an empty hash means no lockfile could be read, and the cache is
// bypassed for this staging run.
func proofDepStageResolveLockfiles(ctx context.Context, base proofDepFetchFunc, targets []string) (map[string]string, string) {
	if base == nil || len(targets) == 0 {
		return nil, ""
	}
	probeCtx, cancel := context.WithTimeout(ctx, proofDepStageCacheProbeTimeout)
	defer cancel()
	ordered := append([]string(nil), targets...)
	sort.Strings(ordered)
	tried := make(map[string]bool)
	found := make(map[string]string)
	probes := 0
	probe := func(candidate string) (string, bool) {
		if content, ok := found[candidate]; ok {
			return content, true
		}
		if tried[candidate] || probes >= proofDepStageCacheMaxProbes || probeCtx.Err() != nil {
			return "", false
		}
		tried[candidate] = true
		probes++
		content, ok := base(probeCtx, candidate)
		if !ok {
			return "", false
		}
		found[candidate] = content
		return content, true
	}
	probeFirst := func(dir string, names []string) bool {
		for _, name := range names {
			if _, ok := probe(proofDepStageJoin(dir, name)); ok {
				return true
			}
		}
		return false
	}
	for _, target := range ordered {
		dirs := proofDepStageLockfileDirs(target)
		switch proofDepStageCacheLanguage(target) {
		case "python":
			markerDir := ""
			for _, dir := range dirs {
				if probeFirst(dir, proofDepStagePythonMarkers) {
					markerDir = dir
					break
				}
			}
			lockDirs := dirs
			if markerDir != "" {
				lockDirs = proofDepStageLockfileDirs(path.Join(markerDir, "manifest"))
			}
			for _, dir := range lockDirs {
				if probeFirst(dir, proofDepStagePythonLockfiles) {
					break
				}
			}
		case "go":
			markerDir := ""
			for _, dir := range dirs {
				if _, ok := probe(proofDepStageJoin(dir, "go.mod")); ok {
					markerDir = dir
					break
				}
			}
			if markerDir != "" {
				probe(proofDepStageJoin(markerDir, "go.sum"))
			}
		case "rust":
			for _, dir := range dirs {
				probe(proofDepStageJoin(dir, "Cargo.toml"))
			}
			for _, dir := range dirs {
				if _, ok := probe(proofDepStageJoin(dir, "Cargo.lock")); ok {
					break
				}
			}
		case "node":
			for _, dir := range dirs {
				if _, ok := probe(proofDepStageJoin(dir, "package.json")); ok {
					break
				}
			}
			lockNames := proofDepStageNodeLockfiles
			for _, dir := range dirs {
				if probeFirst(dir, lockNames) {
					break
				}
			}
		}
	}
	if len(found) == 0 {
		return nil, ""
	}
	return found, proofDepStageLockfileHash(found)
}

func proofDepStageJoin(dir, name string) string {
	if dir == "" || dir == "." {
		return name
	}
	return dir + "/" + name
}

// proofDepStageLockfileHash hashes the lockfile set deterministically:
// sorted paths and each file's content digest under a versioned domain
// prefix, so any lockfile edit changes the hash.
func proofDepStageLockfileHash(files map[string]string) string {
	if len(files) == 0 {
		return ""
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	h := sha256.New()
	h.Write([]byte(proofDepStageCacheKeyVersion))
	for _, p := range paths {
		sum := sha256.Sum256([]byte(files[p]))
		h.Write([]byte{0})
		h.Write([]byte(p))
		h.Write([]byte{0})
		h.Write([]byte(hex.EncodeToString(sum[:])))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func proofDepStageContentDigest(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

type proofDepStageCacheConfig struct {
	MaxEntries   int
	MaxBytes     int
	MaxFiles     int
	MaxFileBytes int
	TTL          time.Duration
	Now          func() time.Time
}

type proofDepStageCacheFile struct {
	content string
	digest  string
	bytes   int
}

type proofDepStageCacheEntry struct {
	key          string
	target       string
	lockfileHash string
	files        map[string]proofDepStageCacheFile
	bytes        int
	storedAt     time.Time
	lastUsed     time.Time
}

type proofDepStageCacheStats struct {
	Hits          uint64
	Misses        uint64
	Stores        uint64
	Evictions     uint64
	Invalidations uint64
	Entries       int
	Bytes         int
}

type proofDepStageCache struct {
	mu            sync.Mutex
	cfg           proofDepStageCacheConfig
	entries       map[string]*proofDepStageCacheEntry
	latest        map[string]string
	totalBytes    int
	hits          uint64
	misses        uint64
	stores        uint64
	evictions     uint64
	invalidations uint64
}

func newProofDepStageCache(cfg proofDepStageCacheConfig) *proofDepStageCache {
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = proofDepStageCacheMaxEntries
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = proofDepStageCacheMaxBytes
	}
	if cfg.MaxFiles <= 0 {
		cfg.MaxFiles = proofDepStageCacheMaxFiles
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = proofDepStageCacheMaxFileBytes
	}
	if cfg.TTL <= 0 {
		cfg.TTL = proofDepStageCacheTTL
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &proofDepStageCache{
		cfg:     cfg,
		entries: make(map[string]*proofDepStageCacheEntry),
		latest:  make(map[string]string),
	}
}

var (
	proofDepStageCacheOnce     sync.Once
	proofDepStageCacheInstance *proofDepStageCache
)

// proofDepStageCacheDefault returns the process-wide staging cache.
func proofDepStageCacheDefault() *proofDepStageCache {
	proofDepStageCacheOnce.Do(func() {
		proofDepStageCacheInstance = newProofDepStageCache(proofDepStageCacheConfig{})
	})
	return proofDepStageCacheInstance
}

func (c *proofDepStageCache) now() time.Time {
	if c == nil || c.cfg.Now == nil {
		return time.Now()
	}
	return c.cfg.Now()
}

func proofDepStageCacheTarget(repo, commit string) string {
	return repo + "\x00" + commit
}

func proofDepStageCacheKey(target, lockfileHash string) string {
	return target + "\x00" + lockfileHash
}

func (c *proofDepStageCache) stats() proofDepStageCacheStats {
	if c == nil {
		return proofDepStageCacheStats{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return proofDepStageCacheStats{
		Hits:          c.hits,
		Misses:        c.misses,
		Stores:        c.stores,
		Evictions:     c.evictions,
		Invalidations: c.invalidations,
		Entries:       len(c.entries),
		Bytes:         c.totalBytes,
	}
}

func (c *proofDepStageCache) hasTarget(repo, commit string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.latest[proofDepStageCacheTarget(repo, commit)]
	return ok
}

func (c *proofDepStageCache) dropLocked(target, key string) {
	entry, ok := c.entries[key]
	if !ok {
		return
	}
	delete(c.entries, key)
	if c.latest[target] == key {
		delete(c.latest, target)
	}
	c.totalBytes -= entry.bytes
	if c.totalBytes < 0 {
		c.totalBytes = 0
	}
}

func (c *proofDepStageCache) invalidateTarget(repo, commit string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	target := proofDepStageCacheTarget(repo, commit)
	if key, ok := c.latest[target]; ok {
		c.dropLocked(target, key)
		c.invalidations++
	}
}

func proofDepStageCacheFileIntact(f proofDepStageCacheFile) bool {
	return f.bytes == len(f.content) && utf8.ValidString(f.content) && proofDepStageContentDigest(f.content) == f.digest
}

// lookup returns the cached files for the repository commit only when the
// stored lockfile hash equals the hash verified for this run and the entry is
// unexpired and intact; otherwise the stale entry is dropped and the lookup
// misses.
func (c *proofDepStageCache) lookup(repo, commit, lockfileHash string) (map[string]proofDepStageCacheFile, bool) {
	if c == nil || lockfileHash == "" {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	target := proofDepStageCacheTarget(repo, commit)
	key, ok := c.latest[target]
	if !ok {
		c.misses++
		return nil, false
	}
	entry, ok := c.entries[key]
	if !ok || entry == nil || entry.lockfileHash != lockfileHash {
		c.dropLocked(target, key)
		c.invalidations++
		c.misses++
		return nil, false
	}
	now := c.now()
	if now.Before(entry.storedAt) || now.Sub(entry.storedAt) > c.cfg.TTL {
		c.dropLocked(target, key)
		c.invalidations++
		c.misses++
		return nil, false
	}
	for _, f := range entry.files {
		if !proofDepStageCacheFileIntact(f) {
			c.dropLocked(target, key)
			c.invalidations++
			c.misses++
			return nil, false
		}
	}
	entry.lastUsed = now
	c.hits++
	out := make(map[string]proofDepStageCacheFile, len(entry.files))
	for p, f := range entry.files {
		out[p] = f
	}
	return out, true
}

// store saves the staged files under the repository commit and lockfile hash,
// bounded by the file-count, file-size and total-byte limits. Entries that do
// not fit are simply not cached.
func (c *proofDepStageCache) store(repo, commit, lockfileHash string, files map[string]string) bool {
	if c == nil || lockfileHash == "" || len(files) == 0 {
		return false
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	entry := &proofDepStageCacheEntry{
		target:       proofDepStageCacheTarget(repo, commit),
		lockfileHash: lockfileHash,
		files:        make(map[string]proofDepStageCacheFile),
		storedAt:     c.now(),
	}
	entry.key = proofDepStageCacheKey(entry.target, lockfileHash)
	entry.lastUsed = entry.storedAt
	for _, p := range paths {
		if len(entry.files) >= c.cfg.MaxFiles {
			break
		}
		content := files[p]
		if p == "" || len(content) == 0 || len(content) > c.cfg.MaxFileBytes || !utf8.ValidString(content) {
			continue
		}
		f := proofDepStageCacheFile{content: content, digest: proofDepStageContentDigest(content), bytes: len(content)}
		entry.files[p] = f
		entry.bytes += f.bytes
	}
	if len(entry.files) == 0 || entry.bytes > c.cfg.MaxBytes {
		return false
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if prevKey, ok := c.latest[entry.target]; ok {
		if prev, ok := c.entries[prevKey]; ok && prev != nil && prev.lockfileHash != lockfileHash {
			c.invalidations++
		}
		c.dropLocked(entry.target, prevKey)
	}
	c.evictExpiredLocked(entry.storedAt)
	for len(c.entries) >= c.cfg.MaxEntries || c.totalBytes+entry.bytes > c.cfg.MaxBytes {
		if !c.evictOldestLocked() {
			break
		}
	}
	c.entries[entry.key] = entry
	c.latest[entry.target] = entry.key
	c.totalBytes += entry.bytes
	c.stores++
	return true
}

func (c *proofDepStageCache) evictExpiredLocked(now time.Time) {
	for key, entry := range c.entries {
		if entry == nil || now.Before(entry.storedAt) || now.Sub(entry.storedAt) > c.cfg.TTL {
			c.dropLocked(entry.target, key)
			c.evictions++
		}
	}
}

func (c *proofDepStageCache) evictOldestLocked() bool {
	var oldestKey string
	var oldest *proofDepStageCacheEntry
	for key, entry := range c.entries {
		if entry == nil {
			delete(c.entries, key)
			continue
		}
		if oldest == nil || entry.lastUsed.Before(oldest.lastUsed) || (entry.lastUsed.Equal(oldest.lastUsed) && key < oldestKey) {
			oldestKey = key
			oldest = entry
		}
	}
	if oldest == nil {
		return false
	}
	c.dropLocked(oldest.target, oldestKey)
	c.evictions++
	return true
}

// proofDepStagingCachedFetch wraps base with the lockfile-hash staging cache.
// On a cache hit the lockfile is probed again first and the cached files are
// only served when its hash still matches the stored entry. A run that
// fetched no repository file (a complete target with no staged dependency)
// neither probes nor caches. finish must be called once staging returns; pass
// true only when staging completed without cancellation so a timed-out run
// never populates the cache.
func proofDepStagingCachedFetch(ctx context.Context, cache *proofDepStageCache, repo, commit string, targets []string, base proofDepFetchFunc) (proofDepFetchFunc, func(ok bool)) {
	if base == nil || cache == nil || repo == "" || commit == "" || len(targets) == 0 {
		return base, func(bool) {}
	}
	var (
		mu        sync.Mutex
		lockfiles map[string]string
		lockHash  string
		cached    map[string]proofDepStageCacheFile
		fetched   = make(map[string]string)
	)
	if cache.hasTarget(repo, commit) {
		files, hash := proofDepStageResolveLockfiles(ctx, base, targets)
		if hash == "" {
			cache.invalidateTarget(repo, commit)
		} else {
			lockfiles, lockHash = files, hash
			if entry, ok := cache.lookup(repo, commit, hash); ok {
				cached = entry
			}
		}
	}
	wrapped := func(fetchCtx context.Context, repoPath string) (string, bool) {
		if content, ok := lockfiles[repoPath]; ok {
			return content, true
		}
		if cached != nil {
			if f, ok := cached[repoPath]; ok && proofDepStageCacheFileIntact(f) {
				return f.content, true
			}
		}
		content, found := base(fetchCtx, repoPath)
		if !found {
			return "", false
		}
		mu.Lock()
		if _, seen := fetched[repoPath]; !seen && len(fetched) < cache.cfg.MaxFiles {
			fetched[repoPath] = content
		}
		mu.Unlock()
		return content, true
	}
	finish := func(ok bool) {
		if !ok {
			return
		}
		mu.Lock()
		newly := make(map[string]string, len(fetched))
		for p, c := range fetched {
			newly[p] = c
		}
		mu.Unlock()
		if len(newly) == 0 && len(cached) == 0 {
			return
		}
		if lockHash == "" {
			files, hash := proofDepStageResolveLockfiles(ctx, base, targets)
			if hash == "" {
				return
			}
			lockfiles, lockHash = files, hash
		}
		merged := make(map[string]string, len(cached)+len(newly))
		for p, f := range cached {
			merged[p] = f.content
		}
		for p, content := range newly {
			merged[p] = content
		}
		cache.store(repo, commit, lockHash, merged)
	}
	return wrapped, finish
}
