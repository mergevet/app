package main

import (
	"fmt"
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
	maxWindowItemRunes        = 60_000
	windowTotalBudgetRunes    = 120_000
	dataWindowMaxRunes        = 50_000
	dataWindowMaxLineRunes    = 2_000
	windowMaxLineRunes        = 2_000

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
	case ".json", ".lock", ".map", ".snap", ".po", ".webmanifest", ".manifest":
		// .json already covers manifest*.json; .webmanifest and .manifest are
		// manifest data files with potentially huge single-line values.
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
	return mergeWindowRanges(ranges)
}

// addedWindowRanges builds merged ranges around individual added postimage
// lines only. Every added line is inside at least one range for any
// contextLines >= 0, so budget shrinking can tighten context around unchanged
// lines without ever hiding an added line. Deletion-only or empty-change
// hunks fall back to hunk postimage spans so a changed file never vanishes.
func addedWindowRanges(hunks []openDiffHunk, totalLines, contextLines int) []windowLineRange {
	if totalLines <= 0 || contextLines < 0 {
		return nil
	}
	var ranges []windowLineRange
	for _, h := range hunks {
		if h.newStart < 1 || !hunkWithinReconstructionWindow(h) {
			continue
		}
		n := h.newStart
		for _, line := range h.lines {
			switch {
			case strings.HasPrefix(line, "+"):
				if n >= 1 && n <= totalLines {
					start := n - contextLines
					if start < 1 {
						start = 1
					}
					end := n + contextLines
					if end > totalLines {
						end = totalLines
					}
					ranges = append(ranges, windowLineRange{start: start, end: end})
				}
				n++
			case strings.HasPrefix(line, "-"), strings.HasPrefix(line, "\\"):
			default:
				n++
			}
		}
	}
	if len(ranges) == 0 {
		return hunkWindowRanges(hunks, totalLines, contextLines)
	}
	return mergeWindowRanges(ranges)
}

func mergeWindowRanges(ranges []windowLineRange) []windowLineRange {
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

func coveredWindowLines(ranges []windowLineRange) int {
	covered := 0
	for _, r := range ranges {
		covered += r.end - r.start + 1
	}
	return covered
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

// clipLinesToRunes clips every line longer than maxLineRunes to maxLineRunes
// total runes (prefix + inline clip marker). Clipping never adds or removes
// lines, so true line numbering is unaffected. The clip marker deliberately
// says "line clipped" (not "lines") so omission-marker detection and
// lineNumbersForContent never mistake it for a window boundary.
func clipLinesToRunes(lines []string, maxLineRunes int) []string {
	out := make([]string, len(lines))
	if maxLineRunes <= 0 {
		copy(out, lines)
		return out
	}
	marker := fmt.Sprintf(" /* [TRUNCATED: line clipped at %d runes] */", maxLineRunes)
	markerRunes := utf8.RuneCountInString(marker)
	keep := maxLineRunes - markerRunes
	if keep < 1 {
		keep = 1
	}
	for i, line := range lines {
		if utf8.RuneCountInString(line) > maxLineRunes {
			runes := []rune(line)
			out[i] = string(runes[:keep]) + marker
		} else {
			out[i] = line
		}
	}
	return out
}

type windowLevel struct {
	contextLines    int
	anchorAddedOnly bool
}

var codeWindowLevels = []windowLevel{
	{contextLines: hunkWindowContextLines}, // 50
	{contextLines: 25},
	{contextLines: 10},
	{contextLines: 3},
	{contextLines: 3, anchorAddedOnly: true},
	{contextLines: 1, anchorAddedOnly: true},
	{contextLines: 0, anchorAddedOnly: true},
}

var dataWindowLevels = []windowLevel{
	{contextLines: dataWindowContextLines}, // 10
	{contextLines: 5},
	{contextLines: 3},
	{contextLines: 1},
	{contextLines: 1, anchorAddedOnly: true},
	{contextLines: 0, anchorAddedOnly: true},
}

func windowRangesAtLevel(hunks []openDiffHunk, total int, lv windowLevel) []windowLineRange {
	if lv.anchorAddedOnly {
		return addedWindowRanges(hunks, total, lv.contextLines)
	}
	return hunkWindowRanges(hunks, total, lv.contextLines)
}

func renderWindowLevel(clippedLines []string, hunks []openDiffHunk, lv windowLevel) string {
	total := len(clippedLines)
	ranges := windowRangesAtLevel(hunks, total, lv)
	if len(ranges) == 0 {
		return ""
	}
	return buildWindowedContent(clippedLines, ranges)
}

// windowContentForHunks returns content bounded to merged hunk windows with
// explicit omission markers and per-line clipping (2,000 runes with an inline
// clip marker on every windowed file), or the original content byte-for-byte
// when windowing would omit too little and the file already fits the per-item
// budget. Context shrinks adaptively (50 -> 25 -> 10 -> 3 for code; tighter
// windows for data files). When hunk context alone cannot fit the per-item
// budget, added-line-anchored windows keep every added line visible (only a
// single added line exceeding the line clip is shortened) instead of sending
// the un-windowed whole file back or tail-clipping away later added lines.
func windowContentForHunks(content string, hunks []openDiffHunk, dataFile bool) string {
	lines := splitLFContentLines(content)
	total := len(lines)
	if total == 0 || len(hunks) == 0 {
		return content
	}
	minOmit := hunkWindowMinOmittedLines
	budget := maxWindowItemRunes
	levels := codeWindowLevels
	if dataFile {
		minOmit = 1
		budget = dataWindowMaxRunes
		levels = dataWindowLevels
	}
	origRunes := utf8.RuneCountInString(content)
	clippedLines := clipLinesToRunes(lines, windowMaxLineRunes)
	linesClipped := !slices.Equal(lines, clippedLines)
	best := ""
	bestRunes := 0
	for i, lv := range levels {
		ranges := windowRangesAtLevel(hunks, total, lv)
		if len(ranges) == 0 {
			return content
		}
		omitted := total - coveredWindowLines(ranges)
		candidate := buildWindowedContent(clippedLines, ranges)
		candRunes := utf8.RuneCountInString(candidate)
		if best == "" || candRunes < bestRunes {
			best, bestRunes = candidate, candRunes
		}
		if lv.anchorAddedOnly {
			// Fallback levels reached only when ordinary context windows
			// exceed the per-item budget; never emit un-windowed content here.
			if candRunes <= budget || i == len(levels)-1 {
				return candidate
			}
			continue
		}
		if omitted < minOmit {
			if dataFile && linesClipped {
				if candRunes <= budget {
					return candidate
				}
				continue
			}
			// Small file / small omitted gap within the per-item budget: keep
			// the caller's exact content byte-for-byte unchanged.
			if origRunes <= maxWindowItemRunes {
				return content
			}
			if candRunes <= budget {
				return candidate
			}
			continue
		}
		if candRunes <= budget {
			return candidate
		}
	}
	return best
}

func windowBudgetSatisfied(contents []ReviewContentItem, sources map[int]string, itemCap int) (int, bool) {
	total := 0
	overItem := false
	for i, item := range contents {
		r := utf8.RuneCountInString(item.Content)
		total += r
		if _, windowable := sources[i]; windowable && itemCap > 0 && r > itemCap {
			overItem = true
		}
	}
	if total > windowTotalBudgetRunes || overItem {
		return total, false
	}
	masked := maskedReviewContents(contents)
	if !isSinglePassContents(contents) || !isSinglePassContents(masked) || !contentsWithinChunkedCaps(masked) {
		return total, false
	}
	return total, true
}

// windowReviewContents enforces the job-wide reviewed-contents budget
// (windowTotalBudgetRunes = 120k runes) and per-windowed-item cap
// (maxWindowItemRunes = 60k runes) on top of per-item windowContentForHunks.
// Items with an entry in sources are windowable from their full source; items
// without one (e.g. PR diff-excerpt fallbacks) are kept unchanged.
//
// Over-budget jobs shrink the largest still-shrinkable windowable items along
// their context schedule (50 -> 25 -> 10 -> 3, then added-line-anchored windows)
// rather than reverting to whole un-windowed originals or dropping files. Every
// admitted file stays present and every omitted line range carries an explicit
// omission marker. Only when added lines themselves (after 2,000-rune line
// clipping) exceed the job budget can the total exceed 120,000 runes.
func windowReviewContents(items []ReviewContentItem, sources map[int]string, hunksByPath map[string][]openDiffHunk) []ReviewContentItem {
	out := append([]ReviewContentItem(nil), items...)
	if len(sources) == 0 {
		return out
	}
	runesNow := make([]int, len(out))
	for i, item := range out {
		runesNow[i] = utf8.RuneCountInString(item.Content)
		if src, ok := sources[i]; ok {
			dataFile := isDataOrGeneratedFile(item.Path, src)
			out[i].Content = windowContentForHunks(src, hunksByPath[item.Path], dataFile)
			runesNow[i] = utf8.RuneCountInString(out[i].Content)
		}
	}
	if _, ok := windowBudgetSatisfied(out, sources, maxWindowItemRunes); ok {
		return out
	}

	nextStep := make(map[int]int, len(sources))
	levelsByIdx := make(map[int][]windowLevel, len(sources))
	maxSteps := 0
	for i, src := range sources {
		levels := codeWindowLevels
		if isDataOrGeneratedFile(out[i].Path, src) {
			levels = dataWindowLevels
		}
		levelsByIdx[i] = levels
		nextStep[i] = 1 // index 0 was the initial windowContentForHunks pass
		maxSteps += len(levels)
	}
	// Greedy largest-first context shrink with strictly advancing level
	// indices: bounded work, deterministic tie-breaking, and no path that
	// drops a changed file or restores un-windowed whole content.
	for steps := 0; steps < maxSteps; steps++ {
		if _, ok := windowBudgetSatisfied(out, sources, maxWindowItemRunes); ok {
			return out
		}
		pick := -1
		pickSize := -1
		for i := range sources {
			if nextStep[i] >= len(levelsByIdx[i]) {
				continue
			}
			if runesNow[i] > pickSize {
				pick, pickSize = i, runesNow[i]
			}
		}
		if pick < 0 {
			break
		}
		src := sources[pick]
		lv := levelsByIdx[pick][nextStep[pick]]
		nextStep[pick]++
		candidate := renderWindowLevel(clipLinesToRunes(splitLFContentLines(src), windowMaxLineRunes), hunksByPath[out[pick].Path], lv)
		if candidate == "" {
			continue
		}
		candRunes := utf8.RuneCountInString(candidate)
		if candRunes < runesNow[pick] {
			out[pick].Content = candidate
			runesNow[pick] = candRunes
		}
	}
	return out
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
