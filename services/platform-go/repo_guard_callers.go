package main

import (
	"regexp"
	"strconv"
	"strings"
)

// Caller-filtered deref: a null/undefined deref claim on an internal
// helper is contradicted when every staged call site passes an
// existence-filtered collection (directly, or through one intermediate
// function whose own callers all filter). The helper must not be
// exported, so staged callers are plausibly complete; the downgrade is
// to advisory, never a deletion.

type guardFuncSpan struct {
	name       string
	file       guardFile
	start, end int // line indexes, inclusive
	params     []string
}

var (
	guardFuncHeadRe       = regexp.MustCompile(`^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)`)
	guardArrowHeadRe      = regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>`)
	guardArrowOneRe       = regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=>`)
	guardPyFuncHeadRe     = regexp.MustCompile(`^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)`)
	guardFilterAssignRe   = regexp.MustCompile(`(?:const|let|var)?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*.*\.filter\(\s*(?:Boolean|\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)?\s*=>\s*[^)]*(?:\.get\(|\.has\(|!=\s*null|!==\s*undefined|!==\s*null))`)
	guardPyFilterAssignRe = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:\[.*\bif\b.*\]|list\(filter\(None,)`)
)

func guardFuncSpans(files []guardFile) []guardFuncSpan {
	var spans []guardFuncSpan
	for _, f := range files {
		for i, line := range f.lines {
			if m := guardFuncHeadRe.FindStringSubmatch(line); m != nil {
				spans = append(spans, guardFuncSpan{name: m[1], file: f, start: i, end: guardBraceEnd(f, i), params: guardParams(m[2])})
				continue
			}
			if m := guardArrowHeadRe.FindStringSubmatch(line); m != nil {
				end := i
				if strings.Contains(line, "{") {
					end = guardBraceEnd(f, i)
				}
				spans = append(spans, guardFuncSpan{name: m[1], file: f, start: i, end: end, params: guardParams(m[2])})
				continue
			}
			if m := guardArrowOneRe.FindStringSubmatch(line); m != nil {
				end := i
				if strings.Contains(line, "{") {
					end = guardBraceEnd(f, i)
				}
				spans = append(spans, guardFuncSpan{name: m[1], file: f, start: i, end: end, params: []string{m[2]}})
				continue
			}
			if m := guardPyFuncHeadRe.FindStringSubmatch(line); m != nil {
				indent := len(m[1])
				end := len(f.lines) - 1
				for j := i + 1; j < len(f.lines); j++ {
					trimmed := strings.TrimSpace(f.lines[j])
					if trimmed == "" {
						continue
					}
					if len(f.lines[j])-len(strings.TrimLeft(f.lines[j], " \t")) <= indent {
						end = j - 1
						break
					}
				}
				spans = append(spans, guardFuncSpan{name: m[2], file: f, start: i, end: end, params: guardParams(m[3])})
			}
		}
	}
	return spans
}

func guardParams(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		name := strings.TrimSpace(strings.Split(strings.Split(p, ":")[0], "=")[0])
		name = strings.Trim(name, "{}[] ")
		if name != "" && name != "self" && name != "cls" {
			out = append(out, name)
		}
	}
	return out
}

func guardBraceEnd(f guardFile, start int) int {
	depth := 0
	seen := false
	for i := start; i < len(f.lines); i++ {
		for _, ch := range f.lines[i] {
			if ch == '{' {
				depth++
				seen = true
			} else if ch == '}' {
				depth--
				if seen && depth == 0 {
					return i
				}
			}
		}
	}
	return len(f.lines) - 1
}

func guardEnclosingSpan(spans []guardFuncSpan, file guardFile, lineIdx int) (guardFuncSpan, bool) {
	var best guardFuncSpan
	found := false
	for _, s := range spans {
		if s.file.path == file.path && lineIdx >= s.start && lineIdx <= s.end {
			if !found || s.start >= best.start {
				best, found = s, true
			}
		}
	}
	return best, found
}

var (
	guardTruthinessFilterRe = regexp.MustCompile(`\.filter\(\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)?\s*=>\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:&&|\))`)
	guardAssignSegmentRe    = regexp.MustCompile(`(?:const|let|var)?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;,]+)`)
)

// guardFilteredVars returns variables in the span assigned from an
// existence filter, with the citation line for each. A variable derived
// by filtering an already-filtered collection (or a ternary between
// filtered collections) stays filtered.
func guardFilteredVars(span guardFuncSpan) map[string]RepoGuardCitation {
	out := map[string]RepoGuardCitation{}
	for i := span.start; i <= span.end && i < len(span.file.lines); i++ {
		line := span.file.lines[i]
		if m := guardFilterAssignRe.FindStringSubmatch(line); m != nil {
			out[m[1]] = guardCitation("caller_filtered_deref", span.file, i, ".filter(")
		}
		if m := guardPyFilterAssignRe.FindStringSubmatch(line); m != nil {
			out[m[1]] = guardCitation("caller_filtered_deref", span.file, i, m[1])
		}
		// const xs = ids.map(id => Store.get(...)).filter(i => i && ...)
		if m := guardTruthinessFilterRe.FindStringSubmatch(line); m != nil && m[1] == m[2] {
			if assign := guardAssignSegmentRe.FindStringSubmatch(line); assign != nil {
				out[assign[1]] = guardCitation("caller_filtered_deref", span.file, i, ".filter(")
			}
		}
	}
	for pass := 0; pass < 3; pass++ {
		for i := span.start; i <= span.end && i < len(span.file.lines); i++ {
			line := span.file.lines[i]
			for _, assign := range guardAssignSegmentRe.FindAllStringSubmatch(line, -1) {
				name, expr := assign[1], assign[2]
				if _, done := out[name]; done {
					continue
				}
				for filtered := range out {
					if regexp.MustCompile(`\b`+regexp.QuoteMeta(filtered)+`\s*\.\s*filter\s*\(`).MatchString(expr) ||
						regexp.MustCompile(`\?\s*`+regexp.QuoteMeta(filtered)+`\b|:\s*`+regexp.QuoteMeta(filtered)+`\s*$`).MatchString(strings.TrimSpace(expr)) {
						out[name] = guardCitation("caller_filtered_deref", span.file, i, ".filter(")
						break
					}
				}
			}
		}
	}
	return out
}

type guardCall struct {
	file    guardFile
	lineIdx int
	argVar  string
	span    guardFuncSpan
	hasSpan bool
}

func guardCallsTo(files []guardFile, spans []guardFuncSpan, symbol string) []guardCall {
	callRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(symbol) + `\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)?`)
	var out []guardCall
	for _, f := range files {
		for i, line := range f.lines {
			if guardDefName(line) == symbol {
				continue
			}
			m := callRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			span, has := guardEnclosingSpan(spans, f, i)
			out = append(out, guardCall{file: f, lineIdx: i, argVar: m[1], span: span, hasSpan: has})
		}
	}
	return out
}

// guardCallFiltered reports whether one call passes a filtered
// collection, directly or through one intermediate function.
func guardCallFiltered(call guardCall, files []guardFile, spans []guardFuncSpan, depth int) (RepoGuardCitation, bool) {
	if !call.hasSpan || call.argVar == "" {
		return RepoGuardCitation{}, false
	}
	if cit, ok := guardFilteredVars(call.span)[call.argVar]; ok {
		return cit, true
	}
	// rows.map(i => i.id): ids of an existence-filtered collection.
	if call.lineIdx < len(call.file.lines) &&
		regexp.MustCompile(`\b`+regexp.QuoteMeta(call.argVar)+`\s*\.\s*map\s*\(`).MatchString(call.file.lines[call.lineIdx]) {
		if cit, ok := guardFilteredVars(call.span)[call.argVar]; ok {
			return cit, true
		}
	}
	// The argument may be an element variable iterated from a filtered
	// collection: ids.reduce((t, id) => ... f(id)) / ids.map(id => f(id))
	// / for id in ids: f(id). If the iterated collection is filtered in
	// this span, or is a parameter whose callers all filter, it counts.
	iterRe := regexp.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(?:reduce|map|forEach|filter)\s*\(\s*\(?\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*,\s*)?` + regexp.QuoteMeta(call.argVar) + `\b`)
	pyIterRe := regexp.MustCompile(`^\s*for\s+` + regexp.QuoteMeta(call.argVar) + `\s+in\s+([A-Za-z_][A-Za-z0-9_]*)`)
	collection := ""
	for i := call.span.start; i <= call.lineIdx && i < len(call.span.file.lines); i++ {
		if m := iterRe.FindStringSubmatch(call.span.file.lines[i]); m != nil {
			collection = m[1]
		}
		if m := pyIterRe.FindStringSubmatch(call.span.file.lines[i]); m != nil {
			collection = m[1]
		}
	}
	target := call.argVar
	if collection != "" {
		target = collection
		if cit, ok := guardFilteredVars(call.span)[collection]; ok {
			return cit, true
		}
	}
	if depth >= 1 {
		return RepoGuardCitation{}, false
	}
	// Parameter of the enclosing function: every caller of that function
	// must pass a filtered collection for the same parameter position.
	paramIdx := -1
	for i, p := range call.span.params {
		if p == target {
			paramIdx = i
		}
	}
	if paramIdx < 0 || call.span.name == "" {
		return RepoGuardCitation{}, false
	}
	callers := guardCallsTo(files, spans, call.span.name)
	if len(callers) == 0 {
		return RepoGuardCitation{}, false
	}
	var citation RepoGuardCitation
	for _, caller := range callers {
		cit, ok := guardCallFiltered(caller, files, spans, depth+1)
		if !ok {
			return RepoGuardCitation{}, false
		}
		citation = cit
	}
	return citation, true
}

func guardRuleCallerFilteredDeref(finding ReviewFinding, flagged guardFile, files []guardFile, symbol string, claim string) ([]RepoGuardCitation, string) {
	if symbol == "" || !guardNoneClaimRe.MatchString(claim) {
		return nil, ""
	}
	// Internal helper only: exported symbols may have unstaged callers.
	content := strings.Join(flagged.lines, "\n")
	if strings.Contains(content, "export") && regexp.MustCompile(`export[^\n]*\b`+regexp.QuoteMeta(symbol)+`\b`).MatchString(content) {
		return nil, ""
	}
	if strings.Contains(content, "module.exports") && strings.Contains(content, symbol) {
		return nil, ""
	}
	spans := guardFuncSpans(files)
	calls := guardCallsTo(files, spans, symbol)
	if len(calls) == 0 {
		return nil, ""
	}
	seen := map[string]bool{}
	var citations []RepoGuardCitation
	for _, call := range calls {
		cit, ok := guardCallFiltered(call, files, spans, 0)
		if !ok {
			return nil, ""
		}
		key := cit.File + ":" + cit.Symbol + ":" + strconv.Itoa(cit.Line)
		if !seen[key] {
			seen[key] = true
			citations = append(citations, cit)
		}
	}
	if len(citations) == 0 {
		return nil, ""
	}
	return citations, "every staged call site of the internal helper passes an existence-filtered collection, so the claimed null dereference cannot be reached through its callers"
}
