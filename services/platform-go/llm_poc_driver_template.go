package main

import (
	"fmt"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Fixed driver templates for Go and Rust PoC targets.
//
// The model contributes only the bug trigger: the statements that call the
// real staged target with the triggering input and assert the locked harm
// oracle. Everything that made model-written Go/Rust drivers flaky is fixed
// here: the package clause and import block, the driver file name and
// location, the toolchain invocation, and the compile-error classification.
// The emitted script keeps the llm_poc contract: it prints exactly one
// POC_RESULT verdict line and is pinned for the identical head/base/confirm
// differential (the template is a pure function of the finding, the staged
// files and the trigger).

const (
	pocDriverTemplateMaxTriggerChars = 16000
	pocDriverTemplateMaxImports      = 16
	pocRustDefaultEdition            = "2015"
)

func pocDriverTemplateLanguage(targetFile string) string {
	switch strings.ToLower(path.Ext(strings.TrimSpace(targetFile))) {
	case ".go":
		return "go"
	case ".rs":
		return "rust"
	}
	return ""
}

// llmPocResponseFieldHint names the JSON fields the generator must return
// for this target: trigger-based for the fixed Go/Rust driver templates,
// script-based for every other language.
func llmPocResponseFieldHint(targetFile string) string {
	if pocDriverTemplateLanguage(targetFile) != "" {
		return "oracle, intent_documented, intent_citation, trigger, and imports"
	}
	return "oracle, intent_documented, intent_citation, language, and script"
}

// buildFixedPocDriverScript turns a model-filled bug trigger into the full
// PoC driver script for a Go or Rust target. It fails closed (error, never a
// partial script) when the trigger is empty or the fixed preconditions (Go
// package clause, valid UTF-8) cannot be resolved.
func buildFixedPocDriverScript(lang string, finding AuditFinding, files []ReviewContentItem, trigger string, imports []string) (string, error) {
	trigger = strings.TrimSpace(strings.ReplaceAll(trigger, "\r\n", "\n"))
	if trigger == "" {
		return "", fmt.Errorf("fixed driver template requires a non-empty bug trigger")
	}
	if !utf8.ValidString(trigger) {
		return "", fmt.Errorf("bug trigger is not valid UTF-8")
	}
	if utf8.RuneCountInString(trigger) > pocDriverTemplateMaxTriggerChars {
		return "", fmt.Errorf("bug trigger exceeds %d characters", pocDriverTemplateMaxTriggerChars)
	}
	if strings.ContainsRune(trigger, 0) {
		return "", fmt.Errorf("bug trigger contains a NUL byte")
	}
	if lang == "go" && len(imports) > pocDriverTemplateMaxImports {
		return "", fmt.Errorf("bug trigger lists more than %d imports", pocDriverTemplateMaxImports)
	}
	switch lang {
	case "go":
		pkg := pocGoTargetPackage(finding.File, files)
		if pkg == "" {
			return "", fmt.Errorf("cannot resolve the Go package clause of %s from the staged target", finding.File)
		}
		return buildGoFixedDriverScript(finding.File, pkg, trigger, imports)
	case "rust":
		dir := path.Dir(finding.File)
		if dir == "" {
			dir = "."
		}
		return buildRustFixedDriverScript(finding.File, dir, pocRustTargetEdition(finding.File, files), trigger)
	}
	return "", fmt.Errorf("no fixed driver template for language %q", lang)
}

var pocGoPackageClauseRe = regexp.MustCompile(`(?m)^\s*package\s+([A-Za-z_][A-Za-z0-9_]*)`)

// pocGoTargetPackage reads the target's package clause from the staged full
// head file with Go's own parser (package clause only), so the fixed test
// file always declares the same package as the code it tests.
func pocGoTargetPackage(targetFile string, files []ReviewContentItem) string {
	content, ok := auditFileContent(files, targetFile)
	if !ok {
		return ""
	}
	fset := token.NewFileSet()
	if parsed, err := parser.ParseFile(fset, targetFile, content, parser.PackageClauseOnly); err == nil &&
		parsed != nil && parsed.Name != nil && parsed.Name.Name != "" {
		return parsed.Name.Name
	}
	if m := pocGoPackageClauseRe.FindStringSubmatch(content); len(m) == 2 {
		return m[1]
	}
	return ""
}

var (
	pocTomlEditionValueRe     = regexp.MustCompile(`^edition\s*=\s*["']((?:2015|2018|2021|2024))["']`)
	pocTomlEditionWorkspaceRe = regexp.MustCompile(`^edition\s*(?:\.\s*workspace\s*=\s*true|=\s*\{\s*workspace\s*=\s*true\s*\})`)
)

// pocTomlStripComment removes a TOML comment (# to end of line) outside
// single- or double-quoted strings, so trailing comments never hide a table
// header or key.
func pocTomlStripComment(line string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return line[:i]
			}
		}
	}
	return line
}

// pocTomlSectionEdition reads the edition key from one TOML table only
// ([package] for a member manifest, [workspace.package] for a workspace root).
// It reports inherits=true when the table delegates the edition to
// [workspace.package] via `edition.workspace = true`.
func pocTomlSectionEdition(content, table string) (edition string, inherits bool) {
	section := ""
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(pocTomlStripComment(strings.TrimSuffix(raw, "\r")))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(strings.Trim(line, "[]"))
			continue
		}
		if section != table {
			continue
		}
		if m := pocTomlEditionValueRe.FindStringSubmatch(line); len(m) == 2 {
			return m[1], false
		}
		if table == "package" && pocTomlEditionWorkspaceRe.MatchString(line) {
			return "", true
		}
	}
	return "", false
}

// pocRustTargetEdition resolves the crate edition like Cargo: the nearest
// staged Cargo.toml [package].edition, or the workspace manifest's
// [workspace.package].edition when the member inherits it; Cargo's default
// edition (2015) when none is declared.
func pocExactFileContent(files []ReviewContentItem, want string) (string, bool) {
	for _, f := range files {
		if f.Path == want {
			return f.Content, true
		}
	}
	return "", false
}

func pocRustTargetEdition(targetFile string, files []ReviewContentItem) string {
	dir := path.Dir(targetFile)
	if dir == "" {
		dir = "."
	}
	memberDir := ""
	memberContent := ""
	for {
		candidate := "Cargo.toml"
		if dir != "." {
			candidate = dir + "/Cargo.toml"
		}
		if content, ok := pocExactFileContent(files, candidate); ok {
			edition, inherits := pocTomlSectionEdition(content, "package")
			if edition != "" {
				return edition
			}
			if inherits {
				memberDir = dir
				memberContent = content
			}
			break
		}
		if dir == "." || dir == "/" {
			return pocRustDefaultEdition
		}
		dir = path.Dir(dir)
	}
	if memberDir == "" {
		return pocRustDefaultEdition
	}
	// A workspace root package inherits from its own [workspace.package].
	if edition, _ := pocTomlSectionEdition(memberContent, "workspace.package"); edition != "" {
		return edition
	}
	if memberDir != "." {
		for _, wdir := range proofDepAncestorDirsOfDir(path.Dir(memberDir)) {
			if wdir == memberDir {
				continue
			}
			if content, ok := pocExactFileContent(files, path.Join(wdir, "Cargo.toml")); ok {
				if edition, _ := pocTomlSectionEdition(content, "workspace.package"); edition != "" {
					return edition
				}
			}
		}
	}
	return pocRustDefaultEdition
}

var pocGoImportPathRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./-]*$`)

// pocGoDriverImports normalizes the model-provided import list: deduplicated,
// sorted, stdlib-or-module-shaped paths only; fmt and testing are supplied by
// the fixed import block.
func pocGoDriverImports(imports []string) []string {
	seen := map[string]bool{"fmt": true, "testing": true}
	out := make([]string, 0, len(imports))
	for _, imp := range imports {
		imp = strings.TrimSpace(imp)
		if imp == "" || seen[imp] || strings.Contains(imp, "..") || strings.HasPrefix(imp, "/") ||
			!pocGoImportPathRe.MatchString(imp) {
			continue
		}
		seen[imp] = true
		out = append(out, imp)
	}
	sort.Strings(out)
	return out
}

func pyQuoteString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\x%02x`, r)
				continue
			}
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func pyQuoteStringSlice(items []string) string {
	quoted := make([]string, 0, len(items))
	for _, item := range items {
		quoted = append(quoted, pyQuoteString(item))
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

func buildGoFixedDriverScript(target, pkg, trigger string, imports []string) (string, error) {
	testDir := path.Dir(target)
	if testDir == "" {
		testDir = "."
	}
	script := strings.NewReplacer(
		"__TARGET__", pyQuoteString(target),
		"__TEST_DIR__", pyQuoteString(testDir),
		"__PACKAGE__", pyQuoteString(pkg),
		"__IMPORTS__", pyQuoteStringSlice(pocGoDriverImports(imports)),
		"__TRIGGER__", pyQuoteString(trigger),
	).Replace(goFixedDriverPythonTemplate)
	return script, nil
}

func buildRustFixedDriverScript(target, targetDir, edition, trigger string) (string, error) {
	// The Go raw string template cannot carry literal backticks (rustc
	// quotes identifiers in backticks); __BT__ is the shell-safe placeholder.
	// Replace it on the template before inserting model-provided values so a
	// trigger that itself contains the placeholder text is not rewritten.
	base := strings.ReplaceAll(rustFixedDriverPythonTemplate, "__BT__", "`")
	script := strings.NewReplacer(
		"__TARGET__", pyQuoteString(target),
		"__TARGET_DIR__", pyQuoteString(targetDir),
		"__EDITION__", pyQuoteString(edition),
		"__TRIGGER__", pyQuoteString(trigger),
	).Replace(base)
	return script, nil
}

const goFixedDriverPythonTemplate = `#!/usr/bin/env python3
# Veriforge fixed Go driver template: the package clause, test file name,
# go test invocation and compile-error classification are fixed. Only the
# bug trigger inside TestVeriforgePocDriver was filled by the model.
import os
import re
import subprocess

TARGET = __TARGET__
TEST_DIR = os.path.abspath(__TEST_DIR__)
PACKAGE = __PACKAGE__
TEST_NAME = "veriforge_poc_driver_test.go"
EXTRA_IMPORTS = __IMPORTS__
TRIGGER = __TRIGGER__

STDLIB_PACKAGES = {
    "bufio", "bytes", "cmp", "context", "encoding", "errors", "fmt", "io",
    "maps", "math", "net", "os", "path", "reflect", "regexp", "slices",
    "sort", "strconv", "strings", "sync", "testing", "time", "unicode",
}

UNUSED_RE = re.compile(r'"([^"\n]+)" imported and not used')
MISSING_RES = [
    re.compile(r'no required module provides package ([^\s;]+)'),
    re.compile(r'missing go\.sum entry for module providing package ([^\s;]+)'),
    re.compile(r'cannot find module providing package ([^\s:;]+)'),
    re.compile(r'cannot find package "([^"]+)"'),
]
VERDICT_RE = re.compile(r'POC_RESULT:(PROVEN|NOT_PROVEN|INCONCLUSIVE):([^\n]*)')


def go_source(extra):
    names = ["fmt", "testing"]
    for name in extra:
        if name not in names:
            names.append(name)
    lines = ["package " + PACKAGE, "", "import ("]
    for name in names:
        lines.append('\t"' + name + '"')
    lines.append(")")
    lines.append("")
    lines.append("func vfPocVerdict(kind string, detail string) {")
    lines.append('\tfmt.Printf("POC_RESULT:%s:%s\\n", kind, detail)')
    lines.append("}")
    lines.append("")
    lines.append("func TestVeriforgePocDriver(t *testing.T) {")
    for line in TRIGGER.splitlines():
        lines.append(("\t" + line).rstrip() if line.strip() else "")
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


def isolate_other_test_files():
    # Only the fixed driver (and a test-file target) may take part in the
    # build; other repo _test.go files are moved aside and restored later.
    target_base = os.path.basename(TARGET)
    if target_base.endswith("_test.go"):
        return []
    moved = []
    for name in sorted(os.listdir(TEST_DIR)):
        full = os.path.join(TEST_DIR, name)
        if name.endswith("_test.go") and name != TEST_NAME and os.path.isfile(full):
            backup = full + ".vfbak"
            os.replace(full, backup)
            moved.append((full, backup))
    return moved


def restore_test_files(moved):
    for full, backup in moved:
        if os.path.exists(backup):
            os.replace(backup, full)


def remask_test_files(moved):
    for full, backup in moved:
        if os.path.exists(full) and not os.path.exists(backup):
            os.replace(full, backup)


def has_module_root(start):
    cur = os.path.abspath(start)
    while True:
        if os.path.isfile(os.path.join(cur, "go.mod")):
            return True
        parent = os.path.dirname(cur)
        if parent == cur:
            return False
        cur = parent


def go_env(module_mode):
    env = dict(os.environ)
    env["GOTOOLCHAIN"] = "local"
    env["GOPROXY"] = "off"
    env["GOSUMDB"] = "off"
    env["GOFLAGS"] = ""
    if not module_mode:
        env["GO111MODULE"] = "off"
    return env


def run_go_test(module_mode):
    # Package mode (module or GOPATH) lets the go tool apply build constraints
    # and file suffixes (GOOS/GOARCH variants) instead of compiling every file
    # in the directory; other repo _test.go files are moved aside by the caller.
    cmd = ["go", "test", "-v", "-vet=off", "-count=1", "-run", "^TestVeriforgePocDriver$", "."]
    return subprocess.run(cmd, cwd=TEST_DIR, env=go_env(module_mode), capture_output=True, text=True, timeout=18)


def probe_sibling_helper(moved, module_mode, name):
    # A name undefined in the driver may be declared by a sibling _test.go
    # file the driver moved aside. Compile the package with those files back
    # in (compile only, -c, never runs a test) and check whether the same
    # undefined error is still reported. Anything else is a build-setup gap:
    # fail closed to INCONCLUSIVE rather than claiming the API is absent.
    restore_test_files(moved)
    try:
        cmd = ["go", "test", "-c", "-vet=off", "-o", os.devnull, "."]
        proc = subprocess.run(cmd, cwd=TEST_DIR, env=go_env(module_mode), capture_output=True, text=True, timeout=18)
        probe_output = (proc.stdout or "") + "\n" + (proc.stderr or "")
        return ("undefined: " + name) not in probe_output
    except (OSError, subprocess.SubprocessError):
        return True
    finally:
        remask_test_files(moved)


def emit(kind, detail):
    detail = " ".join(str(detail).split())[:240]
    if kind == "PROVEN":
        print("POC_RESULT:PROVEN:" + detail)
    elif kind == "NOT_PROVEN":
        print("POC_RESULT:NOT_PROVEN:" + detail)
    else:
        print("POC_RESULT:INCONCLUSIVE:" + detail)


UNDEFINED_RE = re.compile(r"undefined: ([A-Za-z_][A-Za-z0-9_]*)")
SIGNATURE_RE = re.compile(r"has no field or method|unknown field|not enough arguments in call|too many arguments in call")


def in_driver(line):
    return TEST_NAME + ":" in line


def first_error_line(output):
    for line in output.splitlines():
        text = line.strip()
        if text and (".go:" in text or "cannot" in text or "FAIL" in text or "error" in text.lower()):
            return text
    return "unknown"


def classify(output):
    for pattern in MISSING_RES:
        match = pattern.search(output)
        if match:
            return ("INCONCLUSIVE", "import_failed:missing_module:" + match.group(1))
    unused = UNUSED_RE.findall(output)
    if unused:
        return ("UNUSED", unused)
    driver_undefined = None
    any_undefined = None
    signature_driver = False
    signature_any = False
    for line in output.splitlines():
        undefined = UNDEFINED_RE.search(line)
        if undefined:
            if any_undefined is None:
                any_undefined = undefined.group(1)
            if in_driver(line) and driver_undefined is None:
                driver_undefined = undefined.group(1)
        if SIGNATURE_RE.search(line):
            signature_any = True
            if in_driver(line):
                signature_driver = True
    # Only errors located in the fixed driver can mean the trigger named an
    # API the claimed code does not have. Compile errors inside the staged
    # target or its siblings are a staging/dependency problem, not proof that
    # the claimed API is absent.
    if driver_undefined is not None:
        if driver_undefined in STDLIB_PACKAGES:
            return ("INCONCLUSIVE", "compile_failed:missing_import:" + driver_undefined)
        return ("NOT_PROVEN", "compile_missing_api:undefined:" + driver_undefined)
    if any_undefined is not None:
        return ("INCONCLUSIVE", "compile_failed:undefined:" + any_undefined)
    if signature_driver:
        return ("NOT_PROVEN", "compile_missing_api:signature")
    if signature_any:
        return ("INCONCLUSIVE", "compile_failed:" + first_error_line(output))
    if "panic:" in output:
        return ("INCONCLUSIVE", "trigger_panic")
    return ("INCONCLUSIVE", "compile_failed:" + first_error_line(output))


def main():
    if not os.path.isdir(TEST_DIR):
        emit("INCONCLUSIVE", "target_dir_missing")
        return
    module_mode = has_module_root(TEST_DIR)
    moved = isolate_other_test_files()
    try:
        extra = [name for name in EXTRA_IMPORTS if name not in ("fmt", "testing")]
        for _ in range(6):
            source = go_source(extra)
            with open(os.path.join(TEST_DIR, TEST_NAME), "w") as handle:
                handle.write(source)
            try:
                proc = run_go_test(module_mode)
            except FileNotFoundError:
                emit("INCONCLUSIVE", "toolchain_missing:go")
                return
            except subprocess.TimeoutExpired:
                emit("INCONCLUSIVE", "timeout")
                return
            output = (proc.stdout or "") + "\n" + (proc.stderr or "")
            match = VERDICT_RE.search(output)
            if match:
                emit(match.group(1), match.group(2))
                return
            kind, detail = classify(output)
            if kind == "NOT_PROVEN" and detail.startswith("compile_missing_api:undefined:") and moved:
                missing_name = detail[len("compile_missing_api:undefined:"):]
                if probe_sibling_helper(moved, module_mode, missing_name):
                    kind, detail = "INCONCLUSIVE", "compile_failed:undefined_test_helper:" + missing_name
            if kind == "UNUSED":
                drop = [name for name in detail if name in extra]
                if drop:
                    for name in drop:
                        extra.remove(name)
                    continue
                emit("INCONCLUSIVE", "compile_failed:unused_import")
                return
            emit(kind, detail)
            return
        emit("INCONCLUSIVE", "compile_failed:unused_import_retry")
    finally:
        restore_test_files(moved)


main()
`

const rustFixedDriverPythonTemplate = `#!/usr/bin/env python3
# Veriforge fixed Rust harness: the driver file name, include/compile
# commands and compile-error classification are fixed. Only the bug
# trigger inside main() was filled by the model.
import os
import re
import subprocess

TARGET = __TARGET__
TARGET_DIR = os.path.abspath(__TARGET_DIR__)
EDITION = __EDITION__
TRIGGER = __TRIGGER__
DRIVER_NAME = "veriforge_poc_driver.rs"
BIN_NAME = "veriforge_poc_driver_bin"

VERDICT_RE = re.compile(r'POC_RESULT:(PROVEN|NOT_PROVEN|INCONCLUSIVE):([^\n]*)')
CRATE_RE = re.compile(r"can't find crate for __BT__([^__BT__]+)__BT__|use of undeclared crate or module __BT__([^__BT__]+)__BT__")
MODULE_FILE_RE = re.compile(r"file not found for module __BT__([^__BT__]+)__BT__")
UNRESOLVED_IMPORT_RE = re.compile(r"unresolved import __BT__([^__BT__]+)__BT__")
MISSING_API_RE = re.compile(
    r"cannot find (?:function|value|type|macro|attribute)"
    r"|no method named"
    r"|no function or associated item named"
    r"|no variant or associated item named"
    r"|takes \d+ arguments? but \d+ arguments? (?:were|was) supplied"
)
RUST_BUILTIN_ROOTS = ("crate", "self", "super", "std", "core", "alloc")


def body_lines(trigger):
    return [("\t" + line).rstrip() if line.strip() else "" for line in trigger.splitlines()]


def harness_header():
    return [
        "#![allow(dead_code, unused_imports, unused_variables, unused_mut, unused_parens, non_snake_case, unused_macros)]",
        "",
    ]


def include_source(trigger):
    # Root include: target items live at the crate root, so the trigger sees
    # private items and crate:: paths; the verdict helper must be defined
    # here too or the fixed probe trigger could never compile in this shape.
    lines = harness_header()
    lines.append("fn vf_poc_verdict(kind: &str, detail: &str) {")
    lines.append('    println!("POC_RESULT:{}:{}", kind, detail);')
    lines.append("}")
    lines.append('include!("' + os.path.basename(TARGET) + '");')
    lines.extend(harness_body(trigger))
    return "\n".join(lines)


def module_include_source(trigger):
    # The trigger shares the target's module, so private items stay visible;
    # a target fn main() is allowed inside a module.
    lines = harness_header()
    lines.append("fn vf_poc_verdict(kind: &str, detail: &str) {")
    lines.append('    println!("POC_RESULT:{}:{}", kind, detail);')
    lines.append("}")
    lines.append("mod veriforge_poc_target {")
    lines.append("    use crate::vf_poc_verdict;")
    lines.append('    include!("' + os.path.basename(TARGET) + '");')
    lines.append("    pub fn __veriforge_poc_entry() {")
    lines.extend(["    " + line for line in body_lines(trigger)])
    lines.append("    }")
    lines.append("}")
    lines.append("fn main() {")
    lines.append("    veriforge_poc_target::__veriforge_poc_entry();")
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


def module_glob_source(trigger):
    # Last resort: out-of-line module accepts target inner attributes;
    # only public items are reachable through the glob import.
    lines = harness_header()
    lines.append("fn vf_poc_verdict(kind: &str, detail: &str) {")
    lines.append('    println!("POC_RESULT:{}:{}", kind, detail);')
    lines.append("}")
    lines.append('#[path = "' + os.path.basename(TARGET) + '"]')
    lines.append("mod veriforge_poc_target;")
    lines.append("use veriforge_poc_target::*;")
    lines.append("")
    lines.extend(harness_body(trigger))
    return "\n".join(lines)


def harness_body(trigger):
    lines = [
        "fn main() {",
    ]
    lines.extend(body_lines(trigger))
    lines.append("}")
    lines.append("")
    return lines


def emit(kind, detail):
    detail = " ".join(str(detail).split())[:240]
    if kind == "PROVEN":
        print("POC_RESULT:PROVEN:" + detail)
    elif kind == "NOT_PROVEN":
        print("POC_RESULT:NOT_PROVEN:" + detail)
    else:
        print("POC_RESULT:INCONCLUSIVE:" + detail)


def compile_source(source):
    path = os.path.join(TARGET_DIR, DRIVER_NAME)
    with open(path, "w") as handle:
        handle.write(source)
    exe = os.path.join(TARGET_DIR, BIN_NAME)
    cmd = ["rustc", "--edition", EDITION, "-o", exe, DRIVER_NAME]
    proc = subprocess.run(cmd, cwd=TARGET_DIR, capture_output=True, text=True, timeout=8)
    return proc.returncode, (proc.stdout or "") + "\n" + (proc.stderr or ""), exe


def run_binary(exe):
    proc = subprocess.run([exe], cwd=TARGET_DIR, capture_output=True, text=True, timeout=5)
    return proc.returncode, (proc.stdout or "") + "\n" + (proc.stderr or "")


ERROR_START_RE = re.compile(r"^error(?:\[[^\]]+\])?:")


def error_blocks(errors):
    blocks = []
    current = []
    for line in errors.splitlines():
        if ERROR_START_RE.match(line.strip()) and current:
            blocks.append("\n".join(current))
            current = []
        if current or ERROR_START_RE.match(line.strip()):
            current.append(line)
    if current:
        blocks.append("\n".join(current))
    return blocks


def first_error_line(block):
    for line in block.splitlines():
        text = line.strip()
        if ERROR_START_RE.match(text):
            return text[:200]
    return "unknown"


def classify(errors, shape):
    blocks = error_blocks(errors)
    for block in blocks:
        match = CRATE_RE.search(block)
        if match:
            name = match.group(1) or match.group(2)
            if name not in RUST_BUILTIN_ROOTS:
                return ("INCONCLUSIVE", "import_failed:missing_module:" + name)
        match = MODULE_FILE_RE.search(block)
        if match:
            return ("INCONCLUSIVE", "import_failed:missing_module:" + match.group(1))
        match = UNRESOLVED_IMPORT_RE.search(block)
        if match:
            target = match.group(1)
            root = target.split("::")[0]
            if root not in RUST_BUILTIN_ROOTS and "::" not in target:
                return ("INCONCLUSIVE", "import_failed:missing_module:" + root)
            return ("INCONCLUSIVE", "compile_failed:unresolved_import:" + target)
    for block in blocks:
        if not MISSING_API_RE.search(block):
            continue
        in_driver = (DRIVER_NAME + ":") in block
        # A missing API reported on the trigger can only mean the claimed API
        # is absent when the trigger shares the target's scope. Errors inside
        # the target, or in the public-only glob shape where a private item
        # is simply invisible, are staging/visibility limits, not proof.
        if in_driver and shape != "module_glob":
            return ("NOT_PROVEN", "compile_missing_api")
        return ("INCONCLUSIVE", "compile_failed:" + first_error_line(block))
    return ("INCONCLUSIVE", "compile_failed:" + first_error_line(errors))


SHAPES = (
    ("include_root", include_source),
    ("module_include", module_include_source),
    ("module_glob", module_glob_source),
)

PROBE_TRIGGER = 'vf_poc_verdict("NOT_PROVEN", "shape_probe");'


def pick_shape():
    # Choose the harness shape from the target alone, with a fixed probe
    # trigger: a trigger-only error must never push the build into a more
    # restricted shape.
    errors = ""
    last_shape = "include_root"
    for shape, build in SHAPES:
        try:
            code, output, _ = compile_source(build(PROBE_TRIGGER))
        except FileNotFoundError:
            return ("", None, "toolchain_missing")
        except subprocess.TimeoutExpired:
            return ("", None, "timeout")
        if code == 0:
            return (shape, build, "")
        errors = output
        last_shape = shape
    return (last_shape, None, errors)


def main():
    if not os.path.isdir(TARGET_DIR):
        emit("INCONCLUSIVE", "target_dir_missing")
        return
    shape, build, probe_errors = pick_shape()
    if build is None:
        if probe_errors == "toolchain_missing":
            emit("INCONCLUSIVE", "toolchain_missing:rustc")
            return
        if probe_errors == "timeout":
            emit("INCONCLUSIVE", "timeout")
            return
        kind, detail = classify(probe_errors, "module_glob")
        emit(kind, detail)
        return
    try:
        code, output, exe = compile_source(build(TRIGGER))
    except FileNotFoundError:
        emit("INCONCLUSIVE", "toolchain_missing:rustc")
        return
    except subprocess.TimeoutExpired:
        emit("INCONCLUSIVE", "timeout")
        return
    if code != 0:
        kind, detail = classify(output, shape)
        emit(kind, detail)
        return
    try:
        _, run_output = run_binary(exe)
    except subprocess.TimeoutExpired:
        emit("INCONCLUSIVE", "timeout")
        return
    match = VERDICT_RE.search(run_output)
    if match:
        emit(match.group(1), match.group(2))
        return
    if "panicked at" in run_output:
        emit("INCONCLUSIVE", "trigger_panic")
        return
    emit("INCONCLUSIVE", "no_verdict")


main()
`
