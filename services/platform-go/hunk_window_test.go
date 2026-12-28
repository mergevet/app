package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

func numberedFixtureLines(n int) []string {
	lines := make([]string, n)
	for i := 0; i < n; i++ {
		lines[i] = fmt.Sprintf("const value%d = computeItem(%d)", i+1, i+1)
	}
	return lines
}

func TestHunkWindowRangesMergeOverlapAndClampEdges(t *testing.T) {
	hunks := []openDiffHunk{
		{newStart: 5, lines: []string{" ctx5", "+added6", " ctx7"}},
		{newStart: 30, lines: []string{" ctx30", "+added31"}},
	}
	ranges := hunkWindowRanges(hunks, 500, 50)
	if len(ranges) != 1 || ranges[0].start != 1 || ranges[0].end != 81 {
		t.Fatalf("expected overlapping windows merged and clamped to [1,81], got %+v", ranges)
	}

	// Two separated hunks keep separate windows with an explicit middle gap.
	separated := []openDiffHunk{
		{newStart: 50, lines: []string{" a", "+b"}},
		{newStart: 400, lines: []string{" c", "+d"}},
	}
	ranges = hunkWindowRanges(separated, 500, 50)
	if len(ranges) != 2 || ranges[0].start != 1 || ranges[0].end != 101 || ranges[1].start != 350 || ranges[1].end != 451 {
		t.Fatalf("unexpected separated ranges: %+v", ranges)
	}
	lines := numberedFixtureLines(500)
	content := buildWindowedContent(lines, ranges)
	if !strings.HasPrefix(content, lines[0]+"\n") || !strings.Contains(content, formatOmissionMarker(102, 349)) || !strings.Contains(content, formatOmissionMarker(452, 500)) {
		t.Fatalf("windowed content missing edge/gap markers:\n%s", firstNLines(content, 4))
	}

	// Windows separated by less than the margin merge; wider gaps stay separate.
	touching := hunkWindowRanges([]openDiffHunk{
		{newStart: 60, lines: []string{" a", "+b"}},
		{newStart: 130, lines: []string{" c", "+d"}},
	}, 400, 50)
	// First window [10,111], second [80,181] overlap -> merge into [10,181].
	if len(touching) != 1 || touching[0].start != 10 || touching[0].end != 181 {
		t.Fatalf("expected merged overlapping windows [10,181], got %+v", touching)
	}
	clampedEnd := hunkWindowRanges([]openDiffHunk{{newStart: 495, lines: []string{" a", "+b", " c"}}}, 500, 50)
	if len(clampedEnd) != 1 || clampedEnd[0].start != 445 || clampedEnd[0].end != 500 {
		t.Fatalf("expected trailing edge window [445,500], got %+v", clampedEnd)
	}
}

func firstNLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

func TestHunkWindowTrueLineNumbersNearThousand(t *testing.T) {
	lines := numberedFixtureLines(2500)
	// Span: newStart=1000: " ctx999" -> 1001, "-old" removed, "+new1" -> 1002,
	// "+new2" -> 1003, " ctx" -> 1004; postimage span is [1000,1003].
	hunk := openDiffHunk{newStart: 1000, lines: []string{" ctx999", "-old", "+new1", "+new2", " ctx"}}
	lines[999] = "ctx999"
	lines[1000] = "new1"
	lines[1001] = "new2"
	lines[1002] = "ctx"
	content := windowContentForHunks(strings.Join(lines, "\n")+"\n", []openDiffHunk{hunk}, false)
	if content == strings.Join(lines, "\n")+"\n" {
		t.Fatal("expected large file to be windowed")
	}
	if !strings.HasPrefix(content, formatOmissionMarker(1, 949)+"\n") || !strings.Contains(content, formatOmissionMarker(1054, 2500)) {
		t.Fatalf("expected leading and trailing omission markers, got head:\n%s", firstNLines(content, 3))
	}
	nums := lineNumbersForContent(content)
	shown := pythonSplitLines(content)
	if len(nums) != len(shown) || nums[0] != 0 {
		t.Fatalf("lineNumbersForContent length/marker mismatch: %d vs %d", len(nums), len(shown))
	}
	if nums[1] != 950 || shown[1] != lines[949] {
		t.Fatalf("expected first shown line to be true line 950, got num=%d text=%q", nums[1], shown[1])
	}
	found1002 := false
	maxTrue := 0
	for i, n := range nums {
		if n > maxTrue {
			maxTrue = n
		}
		if n == 1002 {
			found1002 = true
			if shown[i] != "new2" {
				t.Fatalf("true line 1002 should be new2 (ctx999 at 1000, new1 at 1001), got %q", shown[i])
			}
		}
		if n == 0 {
			continue
		}
	}
	if !found1002 || maxTrue != 1053 {
		t.Fatalf("expected true line 1002 shown and max true line 1053, got found=%v max=%d", found1002, maxTrue)
	}
	byTrue := contentLinesByTrueLine(content)
	if byTrue[1000] != "new1" || byTrue[999] != "ctx999" || byTrue[1001] != "new2" {
		t.Fatalf("contentLinesByTrueLine misaligned: line1001=%q line1000=%q line1002=%q", byTrue[1000], byTrue[999], byTrue[1001])
	}
}

func TestHunkWindowSmallFileUnchanged(t *testing.T) {
	// Small 60-line file: windows cover everything, omitted == 0 -> byte-identical.
	small := strings.Join(numberedFixtureLines(60), "\n") + "\n"
	hunk := openDiffHunk{newStart: 25, lines: []string{" a", "+b"}}
	if got := windowContentForHunks(small, []openDiffHunk{hunk}, false); got != small {
		t.Fatal("small file content must stay byte-for-byte unchanged")
	}
	// 150-line file with two nearby hunks whose windows merge to omit < 50 lines.
	mid := strings.Join(numberedFixtureLines(150), "\n") + "\n"
	twoClose := []openDiffHunk{
		{newStart: 20, lines: []string{" a", "+b"}},
		{newStart: 140, lines: []string{" c", "+d"}},
	}
	// Windows: [1..71] and [89..150] -> omitted 17 lines < 50 -> unchanged.
	if got := windowContentForHunks(mid, twoClose, false); got != mid {
		t.Fatal("file with small omitted gap must stay unchanged")
	}
	// Tiny data file whose tight window covers all lines stays unchanged too.
	tinyData := strings.Join(numberedFixtureLines(15), "\n") + "\n"
	if got := windowContentForHunks(tinyData, []openDiffHunk{hunk}, true); got != tinyData {
		t.Fatal("data window covering whole small file must stay unchanged")
	}
}

func TestDataOrGeneratedFileDetection(t *testing.T) {
	cases := []struct {
		path    string
		content string
		want    bool
	}{
		{"translations.json", "{}", true},
		{"locales/en/messages.json", "{}", true},
		{"src/i18n/strings.json", "{}", true},
		{"package-lock.json", "{}", true},
		{"pnpm-lock.yaml", "lock", true},
		{"go.sum", "sum", true},
		{"assets/app.min.js", "x", true},
		{"assets/app.min.css", "x", true},
		{"src/__snapshots__/Button.test.ts.snap", "x", true},
		{"src/__snapshots__/Button.test.tsx", "x", true},
		{"data/map.json.map", "{}", true},
		{"po/fr.po", "msgid", true},
		{"internal/gen/pb.go", "// Code generated by protoc-gen-go. DO NOT EDIT.\npackage gen\n", true},
		{"app.webmanifest", "{}", true},
		{"public/SITE.WEBMANIFEST", "{}", true},
		{"public/manifest.webmanifest", "{}", true},
		{"static/browserconfig.manifest", "name=x", true},
		{"public/manifest.json", "{}", true},
		{"public/manifest-v2.json", "{}", true},
		{"src/webmanifest.ts", "export const x = 1", false},
		{"src/manifest-helper.go", "package src", false},
		{"src/app.ts", "const a = 1;", false},
		{"services/platform-go/open_review.go", "package main", false},
		{"src/store.ts", "export const store = {}", false},
	}
	for _, tc := range cases {
		if got := isDataOrGeneratedFile(tc.path, tc.content); got != tc.want {
			t.Errorf("isDataOrGeneratedFile(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestDataJSONNeverSentWholeWithFullFiles(t *testing.T) {
	// ~150k-character translations JSON (evidence PR wikiepeidia#83 scale),
	// kept below the 200k full_files admission cap.
	var b strings.Builder
	b.WriteString("{\n")
	const totalLines = 3600
	for i := 2; i < totalLines; i++ {
		comma := ","
		if i == totalLines-1 {
			comma = ""
		}
		fmt.Fprintf(&b, "  \"key_%04d\": \"translated text value %04d\"%s\n", i, i, comma)
	}
	b.WriteString("}\n")
	fullJSON := b.String()
	fullRunes := utf8.RuneCountInString(fullJSON)
	if fullRunes < 130_000 || fullRunes > 195_000 {
		t.Fatalf("fixture size must sit near 150k and below 200k cap: %d runes", fullRunes)
	}
	// Use hunk at newStart 2100 for exact span math (postimage lines 2100-2101).
	diff := strings.Join([]string{
		"diff --git a/locales/translations.json b/locales/translations.json",
		"--- a/locales/translations.json",
		"+++ b/locales/translations.json",
		"@@ -2100,2 +2100,2 @@",
		"-  \"key_02099\": \"old translation\",",
		"+  \"key_02099\": \"new translation value\",",
		"   \"key_02100\": \"translated text value with several words and extra padding 2100\",",
		"",
	}, "\n")
	input, err := inputFromDiffWithContext(diff, "review", []ReviewContentItem{{Path: "locales/translations.json", Content: fullJSON}}, nil)
	if err != nil {
		t.Fatalf("inputFromDiffWithContext failed: %v", err)
	}
	if len(input.contents) != 1 || input.contents[0].Path != "locales/translations.json" {
		t.Fatalf("expected one content item per path, got %+v", input.contents)
	}
	got := input.contents[0].Content
	if got == fullJSON || utf8.RuneCountInString(got) > 20_000 {
		t.Fatalf("large data JSON was sent nearly whole: %d runes vs %d", utf8.RuneCountInString(got), fullRunes)
	}
	if !strings.Contains(got, "omitted from review context") {
		t.Fatalf("expected explicit omission markers in data JSON windows")
	}
	if input.truncated {
		t.Fatalf("hunk windowing alone must not flag review input as truncated: %+v", input.truncation)
	}
	if !isSinglePassContents(input.contents) {
		t.Fatal("windowed contents must fit single-pass")
	}
	// Data windows use dataWindowContextLines (10) rather than 50: very few source lines shown.
	nums := lineNumbersForContent(got)
	shownCount := 0
	for _, n := range nums {
		if n > 0 {
			shownCount++
		}
	}
	if shownCount > 30 {
		t.Fatalf("expected tight data window (~<=30 lines), got %d shown lines", shownCount)
	}
	if !input.changedLines["locales/translations.json"][2100] {
		t.Fatalf("changedLines must keep true postimage line 2100, got %v", input.changedLines)
	}
}

func TestPullRequestInputBoundsLargeHeadAndKeepsSmallWhole(t *testing.T) {
	sha := strings.Repeat("7", 40)
	lines := numberedFixtureLines(3000)
	lines[1001] = "export const buggyHandler = buildHandler(1002)" // true line 1002
	largeRaw := strings.Join(lines, "\n") + "\n"
	smallRaw := "# Title\nSmall readme file.\n"
	diff := strings.Join([]string{
		"diff --git a/src/big.ts b/src/big.ts",
		"--- a/src/big.ts",
		"+++ b/src/big.ts",
		"@@ -1001,3 +1001,3 @@",
		" const value1001 = computeItem(1001);",
		"-const buggyHandler = buildHandler(0);",
		"+export const buggyHandler = buildHandler(1002)",
		" const value1003 = computeItem(1003);",
		"diff --git a/README.md b/README.md",
		"--- a/README.md",
		"+++ b/README.md",
		"@@ -1,2 +1,2 @@",
		" # Title",
		"-Small readme.",
		"+Small readme file.",
		"",
	}, "\n")
	client := &githubOpenClient{client: &http.Client{Transport: openRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(request.URL.Path, "/info/refs"):
			return openTestResponse(openTestRefs(sha, 7)), nil
		case strings.HasSuffix(request.URL.Path, ".diff"):
			return openTestResponse(diff), nil
		case strings.HasSuffix(request.URL.Path, "/src/big.ts"):
			return openTestResponse(largeRaw), nil
		case strings.HasSuffix(request.URL.Path, "/README.md"):
			return openTestResponse(smallRaw), nil
		default:
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		}
	})}}
	input, consistent, err := client.inputFromPullRequestAtStableHead(context.Background(), openPullRequest{Owner: "o", Repo: "r", Full: "o/r", Number: 7, URL: "https://github.com/o/r/pull/7"}, "review")
	if err != nil || !consistent {
		t.Fatalf("inputFromPullRequestAtStableHead failed: consistent=%v err=%v", consistent, err)
	}
	if len(input.contents) != 2 {
		t.Fatalf("expected 2 contents, got %d", len(input.contents))
	}
	byPath := map[string]string{}
	for _, item := range input.contents {
		byPath[item.Path] = item.Content
	}
	if byPath["README.md"] != smallRaw {
		t.Fatalf("small file raw content must stay unchanged, got %q", byPath["README.md"])
	}
	big := byPath["src/big.ts"]
	if !strings.Contains(big, "omitted from review context") || utf8.RuneCountInString(big) > 12_000 {
		t.Fatalf("large head file was not windowed tightly: %d runes", utf8.RuneCountInString(big))
	}
	nums := lineNumbersForContent(big)
	shown := pythonSplitLines(big)
	foundAdded := false
	for i, n := range nums {
		if n == 1002 {
			foundAdded = true
			if shown[i] != lines[1001] {
				t.Fatalf("line 1002 content mismatch: %q", shown[i])
			}
		}
	}
	if !foundAdded || !input.changedLines["src/big.ts"][1002] {
		t.Fatal("true line 1002 or changedLines entry missing")
	}
}

func TestWindowedCitationVerificationAndScopeClassification(t *testing.T) {
	lines := numberedFixtureLines(2000)
	lines[1001] = "if (!payload.guarded) throw new Error('unguarded payload access')" // true line 1002 (added)
	lines[985] = "const contextOnlyGuard = checkContext(986)"                         // true line 986 (context)
	lines[1550] = "const added1551 = computeItem(1551)"                               // true line 1551 (window 2)
	hunks := []openDiffHunk{
		{newStart: 1000, lines: []string{" ctx", "+if (!payload.guarded) throw new Error('unguarded payload access')", " ctx", "+export const x = 1;", " ctx"}},
		{newStart: 1550, lines: []string{" a", "+const added1551 = 1;", " b"}},
	}
	fullContent := strings.Join(lines, "\n") + "\n"
	content := windowContentForHunks(fullContent, hunks, false)
	contents := []ReviewContentItem{{Path: "src/archive.ts", Content: content}}
	if !anyOmissionMarkers(contents) {
		t.Fatal("expected windowed content with markers")
	}

	// Two model findings at true lines 1002 (changed) and 986 (unchanged context).
	rawFindings := []ReviewFinding{
		{Severity: "high", File: "src/archive.ts", Line: 1002, Title: "missing guard", Evidence: "if (!payload.guarded) throw new Error('unguarded payload access')"},
		{Severity: "medium", File: "src/archive.ts", Line: 986, Title: "context finding", Evidence: "const contextOnlyGuard = checkContext(986)"},
	}
	verified, stats, err := verifyFindingCitations(context.Background(), rawFindings, contents)
	if err != nil || stats.Verified != 2 || len(verified) != 2 {
		t.Fatalf("expected 2 verified findings, got kept=%d stats=%+v err=%v", len(verified), stats, err)
	}
	byTitle := map[string]ReviewFinding{}
	for _, f := range verified {
		byTitle[f.Title] = f
	}
	if byTitle["missing guard"].Line != 1002 || byTitle["context finding"].Line != 986 {
		t.Fatalf("verified findings must keep true file line numbers, got %d and %d", byTitle["missing guard"].Line, byTitle["context finding"].Line)
	}

	files := parseUnifiedDiff(strings.Join([]string{
		"--- a/src/archive.ts",
		"+++ b/src/archive.ts",
		"@@ -1001,2 +1001,3 @@",
		" const value1001 = computeItem(1001);",
		"+if (!payload.guarded) throw new Error('unguarded payload access')",
		" const value1002 = computeItem(1002);",
		"",
	}, "\n"))
	// Added line in this diff is postimage line 1002.
	scoped := classifyFindingScope(changedLinesFromDiffFiles(files), verified)
	scopeByTitle := map[string]string{}
	for _, f := range scoped {
		scopeByTitle[f.Title] = f.Scope
	}
	if scopeByTitle["missing guard"] != findingScopeChanged || scopeByTitle["context finding"] != findingScopeAudit {
		t.Fatalf("scope classification on true lines failed: %v", scopeByTitle)
	}

	// A finding quoting an omission marker as evidence must never verify.
	markerEvidence := formatOmissionMarker(1, 950)
	_, mStats, err := verifyFindingCitations(context.Background(), []ReviewFinding{
		{Severity: "low", File: "src/archive.ts", Line: 951, Title: "marker citation", Evidence: markerEvidence},
	}, contents)
	if err != nil || mStats.Verified != 0 || mStats.Dropped != 1 {
		t.Fatalf("marker line must not verify as code evidence: stats=%+v err=%v", mStats, err)
	}

	// Deterministic check local line index -> true line mapping.
	localIdx := -1
	for i, n := range lineNumbersForContent(content) {
		if n == 1551 {
			localIdx = i + 1
		}
	}
	if localIdx < 1 {
		t.Fatal("line 1551 not found in window 2")
	}
	mapped := mapLocalFindingsToTrueLines([]ReviewFinding{{Severity: "medium", File: "src/archive.ts", Line: localIdx, Evidence: "const added1551 = computeItem(1551)"}}, contents)
	if mapped[0].Line != 1551 {
		t.Fatalf("mapLocalFindingsToTrueLines got %d, want 1551", mapped[0].Line)
	}
	detKept, detStats, err := verifyFindingCitations(context.Background(), mapped, contents)
	if err != nil || detStats.Verified != 1 || detKept[0].Line != 1551 {
		t.Fatalf("deterministic finding failed true-line verification: %+v stats=%+v err=%v", detKept, detStats, err)
	}
}

// shownLinesByTrueLine maps true 1-based postimage line numbers to their shown
// (possibly line-clipped) text for both marker-windowed and sequential content.
func shownLinesByTrueLine(content string) map[int]string {
	out := map[int]string{}
	lines := pythonSplitLines(content)
	if nums := lineNumbersForContent(content); nums != nil {
		for i, n := range nums {
			if n > 0 && i < len(lines) {
				out[n] = strings.TrimSuffix(lines[i], "\r")
			}
		}
		return out
	}
	for i, l := range lines {
		out[i+1] = strings.TrimSuffix(l, "\r")
	}
	return out
}

func expectedAddedLines(files []diffFile) map[string]map[int]string {
	out := map[string]map[int]string{}
	for _, f := range files {
		if f.deleted || f.binary {
			continue
		}
		for _, h := range f.hunks {
			n := h.newStart
			for _, line := range h.lines {
				switch {
				case strings.HasPrefix(line, "+"):
					if out[f.newPath] == nil {
						out[f.newPath] = map[int]string{}
					}
					out[f.newPath][n] = strings.TrimPrefix(line, "+")
					n++
				case strings.HasPrefix(line, "-"), strings.HasPrefix(line, "\\"):
				default:
					n++
				}
			}
		}
	}
	return out
}

func TestWindowBudgetSyntheticAzoLikeNineFiles(t *testing.T) {
	// Synthetic Azo-Print#38 scale from the Round 2 brief: four 37-line
	// *.webmanifest files of ~73.5k chars each with ~2,096-char lines, a
	// studio.html with long inline script lines and separated hunks, three
	// more large HTML files, and one small README file. Kept below the 200k
	// full_files per-item admission cap so both diff/full_files and PR raw-head
	// paths run on the same fixtures.
	paths := []string{
		"studio.html", "site.webmanifest", "app.webmanifest", "manifest-one.webmanifest",
		"manifest-two.webmanifest", "kasse.html", "index.html", "karte.html", "README.md",
	}
	contentsByPath := map[string]string{}
	var diffParts []string

	appendHunkDiff := func(p string, oldStart, newStart, count int, body []string) {
		diffParts = append(diffParts,
			"diff --git a/"+p+" b/"+p, "--- a/"+p, "+++ b/"+p,
			fmt.Sprintf("@@ -%d,%d +%d,%d @@", oldStart, count, newStart, count), strings.Join(body, "\n"))
	}

	// studio.html: 3,000 short lines (~135k) + 12,000-char script lines (~171k total).
	studioLines := make([]string, 3000)
	for i := range studioLines {
		studioLines[i] = fmt.Sprintf("<div class=\"row-%d\">studio row %d</div>", i+1, i+1)
	}
	for _, bigIdx := range []int{299, 300, 301, 1399, 1402, 2000} {
		studioLines[bigIdx] = "<script>" + strings.Repeat("x", 12000) + "</script>"
	}
	studioLines[299] = "<script>new bundle chunk</script>"
	// Added line at true line 1402 is itself > 2,000 runes.
	longAdded := "<script>" + strings.Repeat("L", 2500) + "</script>"
	studioLines[1401] = longAdded
	appendHunkDiff("studio.html", 300, 300, 1, []string{"-old", "+" + studioLines[299]})
	// Second hunk for the SAME file stays under one diff --git header.
	diffParts = append(diffParts,
		"@@ -1402,1 +1402,1 @@", "-old", "+"+longAdded)
	contentsByPath["studio.html"] = strings.Join(studioLines, "\n") + "\n"

	// Four 37-line webmanifests, ~73.5k chars each, one changed line at line 19.
	for w := 1; w <= 4; w++ {
		p := paths[w]
		lines := make([]string, 37)
		lines[0] = "{"
		for i := 1; i <= 35; i++ {
			prefix := fmt.Sprintf("  \"key_%d_%02d\": \"", w, i)
			pad := 2094 - len(prefix)
			lines[i] = prefix + strings.Repeat("a", pad) + "\","
		}
		lines[36] = "}"
		origRaw := strings.Join(lines, "\n") + "\n"
		lines[18] = strings.Replace(lines[18], "aaaa", "bbbb", 1)
		contentsByPath[p] = strings.Join(lines, "\n") + "\n"
		if n := utf8.RuneCountInString(origRaw); n < 73000 || n > 74000 {
			t.Fatalf("webmanifest fixture %s size %d outside 73k-74k target", p, n)
		}
		appendHunkDiff(p, 19, 19, 1, []string{"-old", "+" + lines[18]})
	}

	// kasse.html, index.html and karte.html with 600-char lines (~180-192k raw).
	for _, spec := range []struct {
		p     string
		lines int
		hunk  int
	}{{"kasse.html", 320, 160}, {"index.html", 300, 150}, {"karte.html", 300, 150}} {
		lines := make([]string, spec.lines)
		for i := range lines {
			prefix := fmt.Sprintf("<section data-id=\"%d\">", i+1)
			lines[i] = prefix + strings.Repeat("y", 605-len(prefix)) + "</section>"
		}
		plusText := strings.Replace(lines[spec.hunk-1], "<section", "<changed-section", 1)
		lines[spec.hunk-1] = plusText
		contentsByPath[spec.p] = strings.Join(lines, "\n") + "\n"
		appendHunkDiff(spec.p, spec.hunk, spec.hunk, 1, []string{"-old", "+" + plusText})
	}
	contentsByPath["README.md"] = "# Azo Print\nSmall readme.\n"
	appendHunkDiff("README.md", 1, 1, 2, []string{" # Azo Print", "-Small readme.", "+Small readme."})

	fullFiles := make([]ReviewContentItem, 0, len(paths))
	for _, p := range paths {
		raw := contentsByPath[p]
		if n := utf8.RuneCountInString(raw); n > maxReviewContentChars {
			t.Fatalf("fixture %s runes %d exceed full_files cap %d", p, n, maxReviewContentChars)
		}
		fullFiles = append(fullFiles, ReviewContentItem{Path: p, Content: raw})
	}
	diff := strings.Join(diffParts, "\n") + "\n"
	parsedFiles := parseUnifiedDiff(diff)
	wantAdded := expectedAddedLines(parsedFiles)

	verifyAzoResult := func(label string, input openReviewInput) {
		t.Helper()
		if len(input.contents) != len(paths) {
			t.Fatalf("%s: expected all %d files kept (never drop whole changed file), got %d", label, len(paths), len(input.contents))
		}
		byPath := map[string]string{}
		total := 0
		for _, item := range input.contents {
			byPath[item.Path] = item.Content
			n := utf8.RuneCountInString(item.Content)
			total += n
			if n > maxWindowItemRunes {
				t.Fatalf("%s: item %s exceeds per-item cap %d: %d", label, item.Path, maxWindowItemRunes, n)
			}
		}
		t.Logf("%s job total reviewed contents runes=%d per-file=%v", label, total, func() map[string]int {
			m := map[string]int{}
			for p, c := range byPath {
				m[p] = utf8.RuneCountInString(c)
			}
			return m
		}())
		if total > windowTotalBudgetRunes {
			t.Fatalf("%s: job reviewed contents total %d exceeds budget %d", label, total, windowTotalBudgetRunes)
		}
		for _, p := range paths {
			if _, ok := byPath[p]; !ok {
				t.Fatalf("%s: changed file %s silently missing from reviewed contents", label, p)
			}
		}
		if input.truncated {
			t.Fatalf("%s: window budget selection must not flag review as truncated: %+v", label, input.truncation)
		}
		if byPath["README.md"] != contentsByPath["README.md"] {
			t.Fatalf("%s: small README must stay byte-for-byte unchanged, got len %d", label, len(byPath["README.md"]))
		}
		for p, adds := range wantAdded {
			shown := shownLinesByTrueLine(byPath[p])
			for lineNo, rawText := range adds {
				got, ok := shown[lineNo]
				if !ok {
					t.Fatalf("%s: added line %s:%d missing from reviewed content", label, p, lineNo)
				}
				if utf8.RuneCountInString(rawText) <= windowMaxLineRunes {
					if got != rawText {
						t.Fatalf("%s: added line %s:%d text mismatch: got prefix %q", label, p, lineNo, firstRunes(got, 60))
					}
				} else if !strings.Contains(got, "TRUNCATED: line clipped") || utf8.RuneCountInString(got) > windowMaxLineRunes {
					t.Fatalf("%s: long added line %s:%d not clipped cleanly: len=%d", label, p, lineNo, utf8.RuneCountInString(got))
				}
				if !input.changedLines[p][lineNo] {
					t.Fatalf("%s: changedLines missing %s:%d", label, p, lineNo)
				}
			}
		}
		for _, item := range input.contents {
			if hasOmissionMarkers(item.Content) && maxRuneLineLen(item.Content) > windowMaxLineRunes {
				t.Fatalf("%s: windowed file %s has line > %d runes", label, item.Path, windowMaxLineRunes)
			}
		}
	}

	diffInput, err := inputFromDiffWithContext(diff, "review", fullFiles, nil)
	if err != nil {
		t.Fatalf("inputFromDiffWithContext failed: %v", err)
	}
	verifyAzoResult("diff/full_files", diffInput)

	// Real PR raw-head path with stubbed GitHub transport.
	sha := strings.Repeat("9", 40)
	bySuffix := map[string]string{}
	for p, raw := range contentsByPath {
		bySuffix["/"+p] = raw
	}
	client := &githubOpenClient{client: &http.Client{Transport: openRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(request.URL.Path, "/info/refs"):
			return openTestResponse(openTestRefs(sha, 38)), nil
		case strings.HasSuffix(request.URL.Path, ".diff"):
			return openTestResponse(diff), nil
		default:
			for suffix, raw := range bySuffix {
				if strings.HasSuffix(request.URL.Path, suffix) {
					return openTestResponse(raw), nil
				}
			}
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		}
	})}}
	prInput, consistent, err := client.inputFromPullRequestAtStableHead(context.Background(), openPullRequest{Owner: "azo-system", Repo: "Azo-Print-", Full: "azo-system/Azo-Print-", Number: 38, URL: "https://github.com/azo-system/Azo-Print-/pull/38"}, "review")
	if err != nil || !consistent {
		t.Fatalf("PR path inputFromPullRequestAtStableHead failed: consistent=%v err=%v", consistent, err)
	}
	verifyAzoResult("PR raw-head", prInput)
}

func firstRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		r = r[:n]
	}
	return string(r)
}

func TestWindowContentAdaptiveContextAndLineClipAllFiles(t *testing.T) {
	// Non-data .ts file with 3,000-rune multi-byte lines and a hunk: ctx=50 and
	// ctx=25 exceed 60k even after 2,000-rune line clipping, forcing 50->25->10.
	lines := make([]string, 5000)
	for i := range lines {
		lines[i] = "const x" + fmt.Sprint(i) + " = \"" + strings.Repeat("ü", 3000) + "\""
	}
	lines[2500] = "export const addedLine = compute(2501)" // true line 2501
	full := strings.Join(lines, "\n") + "\n"
	hunks := []openDiffHunk{{newStart: 2501, lines: []string{" ctx", "+" + lines[2500], " ctx"}}}
	got := windowContentForHunks(full, hunks, false)
	if got == full {
		t.Fatal("expected large file windowed")
	}
	if n := utf8.RuneCountInString(got); n > maxWindowItemRunes {
		t.Fatalf("windowed content %d exceeds 60k item cap", n)
	}
	if !hasOmissionMarkers(got) || !strings.Contains(got, "TRUNCATED: line clipped at 2000 runes") {
		t.Fatal("expected omission markers and inline line clip marker on windowed non-data file")
	}
	shown := shownLinesByTrueLine(got)
	if shown[2501] != lines[2500] {
		t.Fatalf("added true line 2501 must stay unclipped and exact, got len %d", len(shown[2501]))
	}
	nums := lineNumbersForContent(got)
	rendered := pythonSplitLines(got)
	for i, n := range nums {
		if n <= 0 {
			continue
		}
		wantLine := lines[n-1]
		if utf8.RuneCountInString(wantLine) > windowMaxLineRunes {
			if !strings.HasPrefix(rendered[i], firstRunes(wantLine, 50)) || !strings.HasSuffix(rendered[i], "*/") {
				t.Fatalf("clipped true line %d not aligned to its original text", n)
			}
		} else if rendered[i] != wantLine {
			t.Fatalf("true line %d text mismatch after clipping", n)
		}
	}
}

func TestWindowReviewContentsExtremeAddedLinesNeverDropsFile(t *testing.T) {
	// 1,200 scattered added lines of ~600 runes each per file (~720k runes of
	// added text per file) exceed 120k even at context 0: added lines must ALL
	// survive (short enough not to be line-clipped), omission markers stay
	// honest, and no file is dropped. Since pure added lines exceed 120k, the
	// target budget yields to the added-line guarantee honestly.
	sources := map[int]string{}
	hunksByPath := map[string][]openDiffHunk{}
	items := make([]ReviewContentItem, 2)
	wantByFile := make([]map[int]string, 2)
	for f := 0; f < 2; f++ {
		p := fmt.Sprintf("src/f%d.ts", f)
		lines := make([]string, 60000)
		for i := range lines {
			lines[i] = fmt.Sprintf("const unchanged%d = \"%s\"", i+1, strings.Repeat("p", 300))
		}
		hunks := make([]openDiffHunk, 0, 1200)
		wantByFile[f] = map[int]string{}
		for a := 0; a < 1200; a++ {
			ln := 30 + a*40
			text := fmt.Sprintf("export const added_%d_%d = \"%s\"", f, a, strings.Repeat("a", 550))
			lines[ln-1] = text
			hunks = append(hunks, openDiffHunk{newStart: ln, lines: []string{"-old", "+" + text}})
			wantByFile[f][ln] = text
		}
		full := strings.Join(lines, "\n") + "\n"
		sources[f] = full
		hunksByPath[p] = hunks
		items[f] = ReviewContentItem{Path: p, Content: full}
	}
	out := windowReviewContents(items, sources, hunksByPath)
	if len(out) != 2 {
		t.Fatal("no file may be dropped")
	}
	for f, item := range out {
		if item.Content == sources[f] {
			t.Fatal("expected windowed content, not whole original")
		}
		if !hasOmissionMarkers(item.Content) {
			t.Fatal("omitted ranges must carry omission markers")
		}
		shown := shownLinesByTrueLine(item.Content)
		for ln, want := range wantByFile[f] {
			if shown[ln] != want {
				t.Fatalf("added line %d missing or wrong in extreme shrink for file %d", ln, f)
			}
		}
	}
}

func TestLineNumbersForContentCRLFAndNoMarkers(t *testing.T) {
	if lineNumbersForContent("a\nb\n") != nil {
		t.Fatal("plain content without markers must return nil numbering")
	}
	// Inline mention that is not a full-line marker is not a marker.
	inline := "const s = \"/* [TRUNCATED: lines 1-5 omitted from review context] */\"\nconst x = 1\n"
	if lineNumbersForContent(inline) != nil {
		t.Fatal("inline string literal mentioning marker text must not trigger window numbering")
	}
	crlf := formatOmissionMarker(1, 950) + "\r\n" + "alpha\r\nbeta\r\n" + formatOmissionMarker(1050, 2000) + "\r\n" + "omega\r\n"
	nums := lineNumbersForContent(crlf)
	if len(nums) == 0 || nums[0] != 0 {
		t.Fatalf("expected marker at index 0 in CRLF content, got %v", nums)
	}
	found951 := false
	for i, n := range nums {
		if n == 951 {
			found951 = true
			if strings.TrimSpace(strings.TrimSuffix(pythonSplitLines(crlf)[i], "\r")) != "alpha" {
				t.Fatalf("CRLF true line 951 mapped to wrong line")
			}
		}
	}
	if !found951 {
		t.Fatalf("true line 951 missing from CRLF numbering: %v", nums)
	}
}

func TestMinifiedSingleLineDataFileNeverSentWhole(t *testing.T) {
	// One huge 120k-char minified JSON line; diff hunk touches line 1.
	minified := "{" + strings.Repeat("\"key\":\"value\",", 10000) + "\"end\":\"1\"}\n"
	if utf8.RuneCountInString(minified) < 100_000 {
		t.Fatalf("minified fixture too small")
	}
	if !isDataOrGeneratedFile("assets/data.json", minified) {
		t.Fatal("expected .json detected as data")
	}
	hunk := openDiffHunk{newStart: 1, lines: []string{"-" + minified[:200], "+" + minified[:180] + "x", " " + minified[:200]}}
	got := windowContentForHunks(minified, []openDiffHunk{hunk}, true)
	if got == minified {
		t.Fatal("minified single-line data file was returned whole and unclipped")
	}
	if maxLen := maxRuneLineLen(got); maxLen > dataWindowMaxLineRunes {
		t.Fatalf("expected data lines clipped to %d runes, got max line %d", dataWindowMaxLineRunes, maxLen)
	}
}

func maxRuneLineLen(s string) int {
	best := 0
	for _, l := range strings.Split(s, "\n") {
		if n := utf8.RuneCountInString(l); n > best {
			best = n
		}
	}
	return best
}
