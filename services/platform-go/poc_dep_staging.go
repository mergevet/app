package main

import (
	"context"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Bounded repository-internal Python import-closure staging for the proof
// gate.
//
// Package-relative imports (for example `from .ontology_fetch import ...`)
// only resolve when the sibling modules are staged next to the target file,
// and a hunk-windowed target excerpt cannot be imported at all. The gate
// fetches the full head target file and its transitive import closure at the
// job's commit SHA through the existing raw GitHub path and adds them to the
// proof bundle so the sandbox runs the real code without stubs. Fetching is
// bounded and fail-closed: modules that cannot be staged are reported by
// name and a non-proven verdict is downgraded to inconclusive (never
// unproven), so an unavailable dependency is never read as evidence the bug
// is absent.
const (
	proofDepStagingMaxFiles     = 20
	proofDepStagingMaxFileChars = 95000
	// Leave room in the sandbox bundle for the entrypoint wrapper and the
	// generated PoC script (each capped by maxCodingFileChars) so staged
	// dependencies are never silently dropped by stageSandboxFiles.
	proofDepStagingHarnessReserve = 8000
	proofDepStagingMaxTotalChars  = maxCodingTotalChars - maxCodingFileChars - proofDepStagingHarnessReserve
	proofDepStagingTimeout        = 12 * time.Second
)

var (
	proofDepRepositoryPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	proofDepCommitPattern     = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

type proofDepFetchFunc func(ctx context.Context, repoPath string) (content string, found bool)

type proofDepStageLimits struct {
	MaxFiles      int
	MaxFileChars  int
	MaxTotalChars int
}

// stageProofDependencies expands the proof bundle with the full head target
// files and the missing repo-internal modules the eligible findings' Python
// targets import. It is a no-op when the job has no fetchable
// repository/commit pair.
func stageProofDependencies(ctx context.Context, job ReviewJob, findings []ReviewFinding, files []ReviewContentItem) ([]ReviewContentItem, map[string][]string) {
	return stageProofDependenciesUsing(ctx, job, findings, files, nil)
}

// stageProofDependenciesUsing is stageProofDependencies with an optional
// replacement fetcher; nil fetches from the job's repository at Commitsha.
func stageProofDependenciesUsing(ctx context.Context, job ReviewJob, findings []ReviewFinding, files []ReviewContentItem, fetch proofDepFetchFunc) ([]ReviewContentItem, map[string][]string) {
	targets := proofDepTargetPaths(findings, files)
	if len(targets) == 0 {
		return files, nil
	}
	owner, repo, ok := splitProofDepRepository(job.Repository)
	sha := strings.TrimSpace(job.CommitSHA)
	if !ok || !proofDepCommitPattern.MatchString(sha) {
		return files, nil
	}
	if fetch == nil {
		client := newGitHubOpenClient()
		pr := openPullRequest{Owner: owner, Repo: repo}
		fetch = func(fetchCtx context.Context, repoPath string) (string, bool) {
			content, _, err := client.rawFileBudgeted(fetchCtx, pr, sha, repoPath, proofDepStagingMaxFileChars, int64(proofDepStagingMaxFileChars)*4+1)
			if err != nil {
				return "", false
			}
			return content, true
		}
	}
	stageCtx, cancel := context.WithTimeout(ctx, proofDepStagingTimeout)
	defer cancel()
	cachedFetch, finishStageCache := proofDepStagingCachedFetch(stageCtx, proofDepStageCacheDefault(), owner+"/"+repo, sha, targets, fetch)
	staged, missing := stageProofDependenciesWithFetcher(stageCtx, files, targets, cachedFetch, proofDepStageLimits{
		MaxFiles:      proofDepStagingMaxFiles,
		MaxFileChars:  proofDepStagingMaxFileChars,
		MaxTotalChars: proofDepStagingMaxTotalChars,
	})
	finishStageCache(stageCtx.Err() == nil)
	return staged, missing
}

// proofDepTargetNeedsFullHead reports whether staged target content is a
// hunk-windowed or line-clipped excerpt (not valid source for import).
func proofDepTargetNeedsFullHead(content string) bool {
	return hasOmissionMarkers(content) || strings.Contains(content, "/* [TRUNCATED: line clipped")
}

func proofDepTargetMissingLabel(target string) string {
	return target + " (full head file)"
}

// stageProofDependenciesWithFetcher fetches the full head file for targets
// that are missing or windowed, then walks the relative-import closure of
// each target breadth-first. Already staged files are traversed but never
// refetched; new modules are masked before being added to the bundle.
func stageProofDependenciesWithFetcher(ctx context.Context, files []ReviewContentItem, targets []string, fetch proofDepFetchFunc, limits proofDepStageLimits) ([]ReviewContentItem, map[string][]string) {
	if limits.MaxFiles <= 0 {
		limits.MaxFiles = proofDepStagingMaxFiles
	}
	if limits.MaxFileChars <= 0 {
		limits.MaxFileChars = proofDepStagingMaxFileChars
	}
	if limits.MaxTotalChars <= 0 {
		limits.MaxTotalChars = proofDepStagingMaxTotalChars
	}
	base := make([]ReviewContentItem, len(files))
	copy(base, files)
	staged := make(map[string]string, len(files))
	index := make(map[string]int, len(files))
	for i, f := range base {
		if p, ok := normalizeGitHubContextPath(f.Path); ok {
			if _, exists := staged[p]; !exists {
				staged[p] = f.Content
				index[p] = i
			}
		}
	}
	replaceStaged := func(p, content string) {
		staged[p] = content
		if i, ok := index[p]; ok {
			base[i].Content = content
			return
		}
		index[p] = len(base)
		base = append(base, ReviewContentItem{Path: p, Content: content})
	}
	added := make([]ReviewContentItem, 0)
	missingByTarget := make(map[string][]string, len(targets))
	tried := make(map[string]bool)
	counted := make(map[string]int)
	fetchedCount := 0
	budgetUsed := 0

	type depItem struct {
		path    string
		content string
	}
	for _, target := range targets {
		missingSet := make(map[string]bool)
		start, ok := staged[target]
		if !ok || proofDepTargetNeedsFullHead(start) {
			full, found := "", false
			if ctx.Err() == nil {
				tried[target] = true
				full, found = fetch(ctx, target)
			}
			if !found || !utf8.ValidString(full) {
				if ok {
					missingSet[proofDepTargetMissingLabel(target)] = true
				}
			} else {
				masked := maskStagedCredentials(full)
				chars := utf8.RuneCountInString(masked)
				if chars > limits.MaxFileChars {
					if ok {
						missingSet[proofDepTargetMissingLabel(target)] = true
					}
				} else if ok {
					if budgetUsed+chars > limits.MaxTotalChars {
						missingSet[proofDepTargetMissingLabel(target)] = true
					} else {
						replaceStaged(target, masked)
						start = masked
					}
				} else if fetchedCount >= limits.MaxFiles || budgetUsed+chars > limits.MaxTotalChars {
					missingSet[proofDepTargetMissingLabel(target)] = true
				} else {
					replaceStaged(target, masked)
					start = masked
					ok = true
					fetchedCount++
				}
			}
		}
		if !ok {
			if len(missingSet) > 0 {
				missingByTarget[target] = proofDepSortedNames(missingSet)
			}
			continue
		}
		if _, done := counted[target]; !done {
			targetChars := utf8.RuneCountInString(start)
			budgetUsed += targetChars
			counted[target] = targetChars
		}
		var queue []depItem
		visited := map[string]bool{}
		queueWithAccount := func(path, content string) bool {
			if _, done := counted[path]; !done {
				chars := utf8.RuneCountInString(content)
				if budgetUsed+chars > limits.MaxTotalChars {
					missingSet[proofDepModuleName(path)] = true
					return false
				}
				budgetUsed += chars
				counted[path] = chars
			}
			if !visited[path] {
				visited[path] = true
				queue = append(queue, depItem{path: path, content: content})
			}
			return true
		}
		enqueue := func(path, content string) {
			for _, initPath := range proofDepAncestorInitPaths(path) {
				if visited[initPath] {
					continue
				}
				if initContent, ok := staged[initPath]; ok {
					queueWithAccount(initPath, initContent)
					continue
				}
				if tried[initPath] || ctx.Err() != nil {
					continue
				}
				tried[initPath] = true
				fetched, found := fetch(ctx, initPath)
				if !found || !utf8.ValidString(fetched) {
					continue
				}
				masked := maskStagedCredentials(fetched)
				chars := utf8.RuneCountInString(masked)
				if chars > limits.MaxFileChars {
					missingSet[proofDepModuleName(initPath)] = true
					continue
				}
				if fetchedCount >= limits.MaxFiles || budgetUsed+chars > limits.MaxTotalChars {
					missingSet[proofDepModuleName(initPath)] = true
					continue
				}
				budgetUsed += chars
				counted[initPath] = chars
				fetchedCount++
				staged[initPath] = masked
				added = append(added, ReviewContentItem{Path: initPath, Content: masked})
				queueWithAccount(initPath, masked)
			}
			queueWithAccount(path, content)
		}
		enqueue(target, start)
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			content := cur.content
			if proofDepTargetNeedsFullHead(content) {
				if tried[cur.path] || ctx.Err() != nil {
					missingSet[proofDepModuleName(cur.path)] = true
					continue
				}
				tried[cur.path] = true
				full, found := fetch(ctx, cur.path)
				if !found || !utf8.ValidString(full) {
					missingSet[proofDepModuleName(cur.path)] = true
					continue
				}
				masked := maskStagedCredentials(full)
				chars := utf8.RuneCountInString(masked)
				prev := counted[cur.path]
				if chars > limits.MaxFileChars || budgetUsed-prev+chars > limits.MaxTotalChars {
					missingSet[proofDepModuleName(cur.path)] = true
					continue
				}
				budgetUsed += chars - prev
				counted[cur.path] = chars
				replaceStaged(cur.path, masked)
				content = masked
			}
			for _, group := range extractPythonRelativeImportGroups(cur.path, content) {
				normGroup := make([]string, 0, len(group))
				for _, cand := range group {
					norm, ok := normalizeGitHubContextPath(cand)
					if !ok || isSecretLikeCodingPath(norm) {
						continue
					}
					normGroup = append(normGroup, norm)
				}
				if len(normGroup) == 0 {
					continue
				}
				missingName := proofDepModuleName(normGroup[len(normGroup)-1])
				if missingName == "" {
					missingName = proofDepModuleName(normGroup[0])
				}
				if stagedHit := firstStagedProofDep(normGroup, staged); stagedHit != "" {
					enqueue(stagedHit, staged[stagedHit])
					continue
				}
				knownMissing := true
				for _, cand := range normGroup {
					if !tried[cand] {
						knownMissing = false
						break
					}
				}
				if knownMissing {
					missingSet[missingName] = true
					continue
				}
				accepted := false
				for _, cand := range normGroup {
					if tried[cand] {
						continue
					}
					if ctx.Err() != nil {
						break
					}
					content, found := fetch(ctx, cand)
					tried[cand] = true
					if !found || !utf8.ValidString(content) {
						continue
					}
					masked := maskStagedCredentials(content)
					chars := utf8.RuneCountInString(masked)
					if chars > limits.MaxFileChars {
						continue
					}
					if fetchedCount >= limits.MaxFiles || budgetUsed+chars > limits.MaxTotalChars {
						break
					}
					budgetUsed += chars
					counted[cand] = chars
					staged[cand] = masked
					added = append(added, ReviewContentItem{Path: cand, Content: masked})
					fetchedCount++
					enqueue(cand, masked)
					accepted = true
					break
				}
				if !accepted {
					missingSet[missingName] = true
				}
			}
		}
		if len(missingSet) > 0 {
			missingByTarget[target] = proofDepSortedNames(missingSet)
		}
	}
	if len(added) == 0 {
		return base, missingByTarget
	}
	out := make([]ReviewContentItem, 0, len(added)+len(base))
	out = append(out, added...)
	out = append(out, base...)
	return out, missingByTarget
}

func proofDepSortedNames(set map[string]bool) []string {
	names := make([]string, 0, len(set))
	for name := range set {
		if name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func firstStagedProofDep(candidates []string, staged map[string]string) string {
	for _, cand := range candidates {
		if _, ok := staged[cand]; ok {
			return cand
		}
	}
	return ""
}

// proofDepAncestorInitPaths lists the parent package __init__.py files of a
// staged module, root package first. Python executes them before the module.
func proofDepAncestorInitPaths(path string) []string {
	parts := strings.Split(path, "/")
	if len(parts) < 2 {
		return nil
	}
	out := make([]string, 0, len(parts)-1)
	for i := 1; i < len(parts); i++ {
		initPath := strings.Join(parts[:i], "/") + "/__init__.py"
		if initPath != path {
			out = append(out, initPath)
		}
	}
	return out
}

// proofDepModuleName renders a candidate repo path as a dotted module name
// (ontology_fetch.py -> ontology_fetch, pkg/sub/__init__.py -> pkg.sub).
func proofDepModuleName(candidate string) string {
	p := strings.TrimSuffix(candidate, ".py")
	p = strings.TrimSuffix(p, "/__init__")
	p = strings.Trim(p, "/")
	if p == "" {
		return ""
	}
	return strings.ReplaceAll(p, "/", ".")
}

func proofDepTargetKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	for strings.HasPrefix(trimmed, "./") {
		trimmed = strings.TrimPrefix(trimmed, "./")
	}
	if norm, ok := normalizeGitHubContextPath(trimmed); ok {
		return norm
	}
	return ""
}

func proofDepTargetPaths(findings []ReviewFinding, files []ReviewContentItem) []string {
	staged := make(map[string]bool, len(files))
	for _, f := range files {
		if p, ok := normalizeGitHubContextPath(f.Path); ok {
			staged[p] = true
		}
	}
	seen := make(map[string]bool)
	var targets []string
	for _, f := range findings {
		if !auditProofGateEligible(f) {
			continue
		}
		p := proofDepTargetKey(f.File)
		if p == "" || seen[p] || !strings.HasSuffix(strings.ToLower(p), ".py") {
			continue
		}
		if !staged[p] {
			continue
		}
		seen[p] = true
		targets = append(targets, p)
	}
	return targets
}

func splitProofDepRepository(raw string) (string, string, bool) {
	trimmed := strings.TrimSpace(raw)
	if !proofDepRepositoryPattern.MatchString(trimmed) {
		return "", "", false
	}
	parts := strings.SplitN(trimmed, "/", 2)
	owner, repo := parts[0], parts[1]
	if !githubNamePattern.MatchString(owner) || !githubNamePattern.MatchString(repo) || strings.HasSuffix(repo, ".git") {
		return "", "", false
	}
	return owner, repo, true
}

// applyMissingProofDependencyOutcome keeps findings whose repo-internal
// dependencies could not be staged fail-closed: the missing module names
// lead the gate reason and any non-proven verdict becomes inconclusive
// (never unproven), so a staging gap cannot refute a finding.
func applyMissingProofDependencyOutcome(finding ReviewFinding, meta AuditProofGate, missing []string) (ReviewFinding, AuditProofGate) {
	if len(missing) == 0 || meta.Verdict == PocVerdictProven {
		return finding, meta
	}
	if meta.RepoGuard != nil && meta.RepoGuard.Status == repoGuardStatusRefuted {
		return finding, meta
	}
	if meta.Differential != nil && meta.Differential.Status == auditProofDifferentialFailed {
		return finding, meta
	}
	note := "missing repo-internal dependency module(s) not staged: " + strings.Join(missing, ", ")
	base := strings.TrimSpace(meta.Reason)
	if base == "" {
		meta.Reason = auditProofDetail(note + "; downgraded to hardening (advisory)")
	} else {
		meta.Reason = auditProofDetail(note + "; " + base)
	}
	meta.ExplorationGraph = append(meta.ExplorationGraph, AuditExplorationNode{
		Step:        len(meta.ExplorationGraph) + 1,
		Kind:        "tried",
		Action:      "dependency_staging",
		Status:      PocVerdictInconclusive,
		EvidenceRef: "deps://missing",
		Detail:      auditProofDetail(note),
	})
	if meta.Verdict != PocVerdictInconclusive || meta.Action != auditProofActionDowngraded || meta.Confirmed {
		meta.Status = PocVerdictInconclusive
		meta.Verdict = PocVerdictInconclusive
		meta.Action = auditProofActionDowngraded
		meta.Confirmed = false
		finding.Scope = findingScopeHardening
	}
	return finding, meta
}
