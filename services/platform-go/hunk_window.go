package main

import (
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Hunk-window context bounding. Pull-request and diff reviews normally need
// the changed hunks plus a bounded margin of surrounding lines, not whole
// files: a small edit in a 150k-character translation JSON or a 1M-character
// multi-file head tree previously upgraded every excerpt to the whole file.
//
// A windowed file is still represented as ONE ReviewContentItem per file
// (unique path, no schema change), with disjoint merged windows joined by
// explicit single-line omission markers. Line numbers shown to the model are
// true original file line numbers: both the AI adapter (_numbered and
// _line_bounds) and the platform (lineNumbersForContent) derive the line
// number of every line from the marker ranges, and citation verification maps
// true line numbers back to source indices before matching evidence. Small
// files and small diffs whose windows omit fewer than
// hunkWindowMinOmittedLines lines are left byte-for-byte unchanged.

const (
	hunkWindowContextLines    = 50
	dataWindowContextLines    = 10
	hunkWindowMinOmittedLines = 50
	maxWindowItemRunes        = 180_000
	windowTotalBudgetRunes    = 700_000
	dataWindowMaxRunes        = 50_000
	dataWindowMaxLineRunes    = 2_000

	omissionMarkerPrefix = "/* [TRUNCATED: lines "
	omissionMarkerSuffix = " omitted from review context] */"
)

type windowLineRange struct {
	start int // 1-based inclusive
	end   int // 1-based inclusive
}

func formatOmissionMarker(from, to int) string {
	return omissionMarkerPrefix + strconv.Itoa(from) + "-" + strconv.Itoa(to) + omissionMarkerSuffix
}

func parseOmissionMarker(line string) (int, int, bool) {
	line = strings.TrimSuffix(line, "\r")
	if !strings.HasPrefix(line, omissionMarkerPrefix) || !strings.HasSuffix(line, omissionMarkerSuffix) {
		return 0, 0, false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(line, omissionMarkerPrefix), omissionMarkerSuffix)
	parts := strings.Split(inner, "-")
	if len(parts) != 2 || !isASCIIDigits(parts[0]) || !isASCIIDigits(parts[1]) {
		return 0, 0, false
	}
	from, errFrom := strconv.Atoi(parts[0])
	to, errTo := strconv.Atoi(parts[1])
	if errFrom != nil || errTo != nil || from < 1 || to < from {
		return 0, 0, false
	}
	return from, to, true
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func hasOmissionMarkers(content string) bool {
	return strings.Contains(content, omissionMarkerPrefix)
}

// splitLFContentLines splits content on LF boundaries, keeping each line's
// trailing '\r' (if CRLF) and dropping only the phantom empty element after a
// final LF. The returned slice index i corresponds to physical file line i+1.
func splitLFContentLines(content string) []string {
	if content == "" {
		return nil
	}
	lines := strings.Split(content, "\n")
	if strings.HasSuffix(content, "\n") {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// isDataOrGeneratedFile reports whether a path (or its content header) is a
// data, lockfile, minified, snapshot, or generated file that must never be
// sent whole on top of a diff. Such files are only shown through hunk windows.
func isDataOrGeneratedFile(filePath, content string) bool {
	p := strings.ToLower(strings.TrimSpace(filePath))
	base := path.Base(p)
	if isLockfilePath(base) {
		return true
	}
	switch path.Ext(base) {
	case ".json", ".lock", ".map", ".snap", ".po":
		return true
	}
	if strings.HasSuffix(base, ".min.js") || strings.HasSuffix(base, ".min.css") || strings.HasSuffix(base, ".snapshot") {
		return true
	}
	if strings.Contains(p, "__snapshots__/") || strings.Contains(p, "/locales/") || strings.Contains(p, "/translations/") || strings.Contains(p, "/i18n/") {
		return true
	}
	head := content
	if len(head) > 1024 {
		head = head[:1024]
	}
	if strings.Contains(head, "DO NOT EDIT") && strings.Contains(head, "Code generated") {
		return true
	}
	return false
}

// hunkPostimageSpan returns the 1-based postimage line span covered by hunk.
// A deletion-only hunk anchors on its newStart line so surrounding context
// still renders.
func hunkPostimageSpan(hunk openDiffHunk) (int, int, bool) {
	if hunk.newStart < 1 || !hunkWithinReconstructionWindow(hunk) {
		return 0, 0, false
	}
	n := hunk.newStart
	for _, line := range hunk.lines {
		switch {
		case strings.HasPrefix(line, "+"):
			n++
		case strings.HasPrefix(line, "-"), strings.HasPrefix(line, "\\"):
			// Removed lines and no-newline markers have no postimage line.
		case strings.HasPrefix(line, " ") || line == "":
			n++
		}
	}
	end := n - 1
	if end < hunk.newStart {
		end = hunk.newStart
	}
	return hunk.newStart, end, true
}

// hunkWindowRanges computes merged, clamped windows of contextLines around
// every hunk's postimage span. Windows that overlap or touch are merged so
// lines are never duplicated and line numbers stay contiguous within a window.
func hunkWindowRanges(hunks []openDiffHunk, totalLines, contextLines int) []windowLineRange {
	if totalLines <= 0 || contextLines < 0 {
		return nil
	}
	ranges := make([]windowLineRange, 0, len(hunks))
	for _, h := range hunks {
		start, end, ok := hunkPostimageSpan(h)
		if !ok || start > totalLines {
			continue
		}
		wStart := start - contextLines
		if wStart < 1 {
			wStart = 1
		}
		wEnd := end + contextLines
		if wEnd > totalLines {
			wEnd = totalLines
		}
		if wStart > wEnd {
			continue
		}
		ranges = append(ranges, windowLineRange{start: wStart, end: wEnd})
	}
	if len(ranges) == 0 {
		return nil
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].start != ranges[j].start {
			return ranges[i].start < ranges[j].start
		}
		return ranges[i].end < ranges[j].end
	})
	merged := make([]windowLineRange, 0, len(ranges))
	for _, r := range ranges {
		if len(merged) == 0 || r.start > merged[len(merged)-1].end+1 {
			merged = append(merged, r)
			continue
		}
		if r.end > merged[len(merged)-1].end {
			merged[len(merged)-1].end = r.end
		}
	}
	return merged
}

func buildWindowedContent(lines []string, ranges []windowLineRange) string {
	var b strings.Builder
	lastShown := 0
	appendPart := func(text string) {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(text)
	}
	for _, r := range ranges {
		if r.start < 1 || r.end < r.start || r.end > len(lines) {
			continue
		}
		if r.start > lastShown+1 {
			appendPart(formatOmissionMarker(lastShown+1, r.start-1))
		}
		for lineNo := r.start; lineNo <= r.end; lineNo++ {
			appendPart(lines[lineNo-1])
		}
		lastShown = r.end
	}
	if lastShown < len(lines) {
		appendPart(formatOmissionMarker(lastShown+1, len(lines)))
	}
	return b.String() + "\n"
}

func clipLinesToRunes(lines []string, maxLineRunes int) []string {
	out := make([]string, len(lines))
	for i, line := range lines {
		if utf8.RuneCountInString(line) > maxLineRunes {
			runes := []rune(line)
			out[i] = string(runes[:maxLineRunes])
		} else {
			out[i] = line
		}
	}
	return out
}

// windowContentForHunks returns content bounded to merged hunk windows with
// explicit omission markers, or the original content byte-for-byte when
// windowing would omit too little (small files / small diffs) or cannot be
// kept within the single-pass per-item budget.
func windowContentForHunks(content string, hunks []openDiffHunk, dataFile bool) string {
	lines := splitLFContentLines(content)
	total := len(lines)
	if total == 0 || len(hunks) == 0 {
		return content
	}
	contexts := []int{hunkWindowContextLines, 25, 10, 0}
	minOmit := hunkWindowMinOmittedLines
	budget := maxWindowItemRunes
	linesClipped := false
	if dataFile {
		contexts = []int{dataWindowContextLines, 5, 2, 0}
		minOmit = 1
		budget = dataWindowMaxRunes
		origLines := lines
		lines = clipLinesToRunes(lines, dataWindowMaxLineRunes)
		linesClipped = !slices.Equal(origLines, lines)
	}
	var lastAttempt string
	for _, ctxLines := range contexts {
		ranges := hunkWindowRanges(hunks, total, ctxLines)
		if len(ranges) == 0 {
			return content
		}
		covered := 0
		for _, r := range ranges {
			covered += r.end - r.start + 1
		}
		omitted := total - covered
		if omitted <= 0 || omitted < minOmit {
			if dataFile && linesClipped {
				// A minified / single-line data file whose window covers every
				// line still must not be sent whole with megabyte-long lines;
				// clipping lines keeps line count (and numbering) identical.
				clippedContent := buildWindowedContent(lines, ranges)
				if utf8.RuneCountInString(clippedContent) <= budget {
					return clippedContent
				}
				if clipped := clipRunesAtLineBoundary(clippedContent, budget); clipped != "" {
					return clipped
				}
			}
			// Small file / small diff (or windows already span every line):
			// keep the caller's exact content unchanged.
			return content
		}
		candidate := buildWindowedContent(lines, ranges)
		lastAttempt = candidate
		if utf8.RuneCountInString(candidate) <= budget {
			return candidate
		}
	}
	if !dataFile {
		// Could not fit single-pass per-item cap even with hunk-only context:
		// leave un-windowed so legacy chunking handles it without markers.
		return content
	}
	if clipped := clipRunesAtLineBoundary(lastAttempt, budget); clipped != "" {
		return clipped
	}
	return lastAttempt
}

// boundWindowedContentsSinglePass guarantees that if the returned contents
// carry omission markers, they fit single-pass budgets comfortably (leaving
// room for masking growth). Marker-bearing items over budget are replaced by
// their un-windowed originals, which contain no generated markers.
func boundWindowedContentsSinglePass(contents []ReviewContentItem, originals map[int]string) []ReviewContentItem {
	if !anyOmissionMarkers(contents) {
		return contents
	}
	out := append([]ReviewContentItem(nil), contents...)
	for {
		total := 0
		markerCount := 0
		for _, item := range out {
			runes := utf8.RuneCountInString(item.Content)
			total += runes
			if hasOmissionMarkers(item.Content) {
				markerCount++
			}
		}
		if markerCount == 0 {
			return out
		}
		overTotal := total > windowTotalBudgetRunes
		overItem := false
		for _, item := range out {
			if hasOmissionMarkers(item.Content) && utf8.RuneCountInString(item.Content) > maxWindowItemRunes {
				overItem = true
				break
			}
		}
		if !overTotal && !overItem && isSinglePassContents(out) && isSinglePassContents(maskedReviewContents(out)) {
			return out
		}
		reverted := false
		for i := range out {
			if !hasOmissionMarkers(out[i].Content) {
				continue
			}
			orig, ok := originals[i]
			if !ok || hasOmissionMarkers(orig) {
				continue
			}
			out[i].Content = orig
			reverted = true
			break
		}
		if !reverted {
			return out
		}
	}
}

func anyOmissionMarkers(contents []ReviewContentItem) bool {
	for _, item := range contents {
		if hasOmissionMarkers(item.Content) {
			return true
		}
	}
	return false
}

// lineNumbersForContent returns, for every line of pythonSplitLines(content)
// (the exact sequence _numbered numbers in the AI adapter), the 1-based
// original file line number to display. Marker lines get 0. When content has
// no valid omission markers it returns nil so callers keep their historical
// 1..N sequential numbering.
func lineNumbersForContent(content string) []int {
	if !hasOmissionMarkers(content) {
		return nil
	}
	lines := pythonSplitLines(content)
	lfLines := splitLFContentLines(content)
	// lfTrue[physicalLine] is the true file line number for that LF line, or 0
	// when the LF line is an omission marker. Index 0 is unused.
	lfTrue := make([]int, len(lfLines)+2)
	nextTrue := 1
	validMarkers := 0
	for j, lfLine := range lfLines {
		phys := j + 1
		if _, to, ok := parseOmissionMarker(lfLine); ok {
			lfTrue[phys] = 0
			nextTrue = to + 1
			validMarkers++
			continue
		}
		lfTrue[phys] = nextTrue
		nextTrue++
	}
	if validMarkers == 0 {
		return nil
	}
	trailingTrue := nextTrue
	if len(lfLines) > 0 && lfTrue[len(lfLines)] == 0 {
		// Content ends with an omission marker followed by a newline: the
		// phantom trailing split line sits in the omitted tail, so render it
		// unnumbered (0) rather than inventing a line number past the window.
		trailingTrue = 0
	}
	lfTrue[len(lfLines)+1] = trailingTrue
	physMap := pythonSplitLineMap(content)
	numbers := make([]int, len(lines))
	for i := range numbers {
		if i < len(physMap) {
			phys := physMap[i]
			if phys >= 1 && phys <= len(lfLines) {
				numbers[i] = lfTrue[phys]
				continue
			}
		}
		numbers[i] = trailingTrue
	}
	return numbers
}

// contentLinesByTrueLine returns source lines addressable by true file line
// number at index trueLine-1. For contents without markers it is the plain
// pythonSplitLines result.
func contentLinesByTrueLine(content string) []string {
	lines := pythonSplitLines(content)
	numbers := lineNumbersForContent(content)
	if numbers == nil {
		return lines
	}
	maxLine := 0
	for _, n := range numbers {
		if n > maxLine {
			maxLine = n
		}
	}
	out := make([]string, maxLine)
	for i, n := range numbers {
		if n > 0 && i < len(lines) {
			out[n-1] = lines[i]
		}
	}
	return out
}

// mapLocalFindingsToTrueLines converts deterministic check findings (whose
// Line is a 1-based local line index into item.Content) to true original file
// line numbers before citation verification. No-op for un-windowed content.
func mapLocalFindingsToTrueLines(findings []ReviewFinding, contents []ReviewContentItem) []ReviewFinding {
	if len(findings) == 0 || !anyOmissionMarkers(contents) {
		return findings
	}
	numsByPath := make(map[string][]int, len(contents))
	for _, item := range contents {
		if nums := lineNumbersForContent(item.Content); nums != nil {
			if _, exists := numsByPath[item.Path]; !exists {
				numsByPath[item.Path] = nums
			}
		}
	}
	out := make([]ReviewFinding, len(findings))
	copy(out, findings)
	for i := range out {
		nums := numsByPath[out[i].File]
		idx := out[i].Line - 1
		if nums != nil && idx >= 0 && idx < len(nums) && nums[idx] > 0 {
			out[i].Line = nums[idx]
		}
	}
	return out
}

// localLineForTrueLine maps a model-reported true file line number to the
// 1-based local index in source.lines (the shown content). True lines follow a
// strictly increasing order with 0 at marker positions, so a binary search
// finds either the exact shown line or the next shown line after a gap.
func localLineForTrueLine(trueLines []int, trueLine int) int {
	if trueLine < 1 {
		trueLine = 1
	}
	idx := sort.Search(len(trueLines), func(i int) bool {
		return trueLines[i] >= trueLine
	})
	if idx >= len(trueLines) {
		if len(trueLines) == 0 {
			return 1
		}
		return len(trueLines)
	}
	return idx + 1
}
