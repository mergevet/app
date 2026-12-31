package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// Sandbox static runner: Python compile/undefined-name/test checks and
// JS syntax checks executed inside the existing E2B sandbox broker, head
// files staged under head/ and reconstructed base files under base/.
// The script prints one STATIC_JSON line with head-only diagnostics.

const (
	staticPythonEntrypoint = "__mergevet_static__.py"
	staticNodeEntrypoint   = "__mergevet_static__.mjs"
	staticConfigPath       = "__mergevet_static_config__.json"
)

type sandboxStaticRunner struct {
	prover *pocProverService
}

type staticSandboxConfig struct {
	Target       string `json:"target"`
	FindingLine  int    `json:"finding_line"`
	ChangedLines []int  `json:"changed_lines"`
	BaseAbsent   bool   `json:"base_absent"`
}

func (r *sandboxStaticRunner) RunStatic(ctx context.Context, finding ReviewFinding, headFiles, baseFiles []ReviewContentItem, changed map[int]bool) ([]StaticDiagnostic, error) {
	if r == nil || r.prover == nil || strings.TrimSpace(r.prover.sandboxSocket) == "" || r.prover.sandboxClient == nil {
		return nil, errAuditProofSandboxUnavailable
	}
	if filepath.IsAbs(finding.File) || strings.Contains(finding.File, "..") {
		return nil, fmt.Errorf("finding file path %q is not a staged relative path", finding.File)
	}
	ext := strings.ToLower(filepath.Ext(finding.File))
	var language, entrypoint, script string
	switch ext {
	case ".py":
		language, entrypoint, script = "python", staticPythonEntrypoint, staticPythonScript
	case ".js", ".mjs", ".cjs":
		language, entrypoint, script = "node", staticNodeEntrypoint, staticNodeScript
	default:
		return nil, fmt.Errorf("no sandbox static checker for %s", ext)
	}
	changedLines := make([]int, 0, len(changed))
	for line := range changed {
		changedLines = append(changedLines, line)
	}
	baseAbsent := true
	for _, item := range baseFiles {
		if item.Path == finding.File {
			baseAbsent = false
		}
	}
	for _, item := range append(append([]ReviewContentItem(nil), headFiles...), baseFiles...) {
		if item.Path == finding.File && len(item.Content) > maxCodingFileChars {
			return nil, fmt.Errorf("target file exceeds the sandbox staging cap; static differential is inconclusive rather than checking a truncated file")
		}
	}
	configJSON, err := json.Marshal(staticSandboxConfig{Target: finding.File, FindingLine: finding.Line, ChangedLines: changedLines, BaseAbsent: baseAbsent})
	if err != nil {
		return nil, err
	}
	files := []codingFileInput{
		{Path: entrypoint, Content: script},
		{Path: staticConfigPath, Content: string(configJSON)},
	}
	// Stage both target revisions before anything else so the file-count
	// cap can never starve the base target and fake head-only evidence.
	staged := map[string]bool{}
	stageTarget := func(prefix string, items []ReviewContentItem) {
		for _, item := range items {
			if item.Path == finding.File && !staged[prefix+"/"+item.Path] {
				staged[prefix+"/"+item.Path] = true
				files = append(files, codingFileInput{Path: prefix + "/" + item.Path, Content: item.Content})
			}
		}
	}
	stageTarget("head", headFiles)
	stageTarget("base", baseFiles)
	addSide := func(prefix string, items []ReviewContentItem) {
		ordered := append([]ReviewContentItem(nil), items...)
		seen := map[string]bool{}
		for _, item := range ordered {
			if len(files) >= maxCodingFiles {
				return
			}
			if seen[item.Path] || staged[prefix+"/"+item.Path] || item.Path == entrypoint || item.Path == staticConfigPath || isSecretLikeCodingPath(item.Path) {
				continue
			}
			seen[item.Path] = true
			content := item.Content
			if len(content) > maxCodingFileChars {
				content = strings.ToValidUTF8(content[:maxCodingFileChars], "")
			}
			files = append(files, codingFileInput{Path: prefix + "/" + item.Path, Content: content})
		}
	}
	addSide("head", headFiles)
	addSide("base", baseFiles)

	resp, _, err := r.prover.executeInE2BSandbox(ctx, language, entrypoint, files)
	if err != nil {
		return nil, err
	}
	if resp.TimedOut {
		return nil, errors.New("sandbox static checks timed out")
	}
	for _, line := range strings.Split(resp.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "STATIC_JSON:") {
			continue
		}
		var payload struct {
			Diagnostics []StaticDiagnostic `json:"diagnostics"`
			Error       string             `json:"error"`
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "STATIC_JSON:")), &payload); err != nil {
			return nil, fmt.Errorf("decode sandbox static result: %w", err)
		}
		if payload.Error != "" {
			return nil, errors.New(payload.Error)
		}
		for i := range payload.Diagnostics {
			payload.Diagnostics[i].Message = auditProofDetail(payload.Diagnostics[i].Message)
		}
		return payload.Diagnostics, nil
	}
	return nil, errors.New("sandbox static checks produced no result")
}

const staticPythonScript = `
import ast, builtins, json, os, subprocess, sys

def load(side, target):
    path = os.path.join(side, target)
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()

def syntax_diag(source, target):
    try:
        compile(source, target, "exec")
        return None
    except SyntaxError as exc:
        return {"tool": "python_compile", "file": target, "line": exc.lineno or 0,
                "message": "syntax error: " + (exc.msg or "invalid syntax")}

def defined_names(tree):
    names = set(dir(builtins))
    star = False
    future_annotations = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                names.add((a.asname or a.name).split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module == "__future__":
                for a in node.names:
                    if a.name == "annotations":
                        future_annotations = True
            for a in node.names:
                if a.name == "*":
                    star = True
                else:
                    names.add(a.asname or a.name)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = node.args
                for a in list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs):
                    names.add(a.arg)
                if args.vararg:
                    names.add(args.vararg.arg)
                if args.kwarg:
                    names.add(args.kwarg.arg)
        elif isinstance(node, ast.arg):
            names.add(node.arg)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            names.add(node.id)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names.add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            names.update(node.names)
    return names, star, future_annotations

def undefined_diags(source, target):
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    names, star, future_annotations = defined_names(tree)
    if star:
        return []
    annotation_ids = set()
    if future_annotations:
        for node in ast.walk(tree):
            ann = getattr(node, "annotation", None)
            if ann is not None:
                for sub in ast.walk(ann):
                    annotation_ids.add(id(sub))
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.returns is not None:
                for sub in ast.walk(node.returns):
                    annotation_ids.add(id(sub))
    out = []
    seen = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id in names or id(node) in annotation_ids:
                continue
            key = (node.id, node.lineno)
            if key in seen:
                continue
            seen.add(key)
            out.append({"tool": "python_undefined", "file": target, "line": node.lineno,
                        "message": "undefined name: " + node.id})
    return out

def run_tests(side):
    if not os.path.isdir(side):
        return None
    has_tests = False
    for root, _dirs, files in os.walk(side):
        for name in files:
            if (name.startswith("test_") or name.endswith("_test.py")) and name.endswith(".py"):
                has_tests = True
    if not has_tests:
        return None
    ran = 0
    ok = True
    out = ""
    try:
        for pattern in ("test_*.py", "*_test.py"):
            proc = subprocess.run(
                [sys.executable, "-m", "unittest", "discover", "-s", side, "-p", pattern],
                capture_output=True, text=True, timeout=20)
            chunk = (proc.stdout or "") + (proc.stderr or "")
            out += chunk
            for line in chunk.splitlines():
                if line.startswith("Ran ") and " test" in line:
                    try:
                        ran += int(line.split()[1])
                    except Exception:
                        pass
            if proc.returncode != 0:
                ok = False
        return {"ran": ran, "ok": ok, "out": out[-4000:]}
    except Exception:
        return None

def main():
    with open("__mergevet_static_config__.json", encoding="utf-8") as fh:
        cfg = json.load(fh)
    target = cfg["target"]
    head = load("head", target)
    base = load("base", target)
    if base is None and not cfg.get("base_absent"):
        print("STATIC_JSON:" + json.dumps({"diagnostics": [], "error": "base target was not staged; static differential is inconclusive"}))
        return
    diagnostics = []
    if head is not None:
        head_syntax = syntax_diag(head, target)
        base_syntax = syntax_diag(base, target) if base is not None else None
        if head_syntax and not base_syntax:
            diagnostics.append(head_syntax)
        elif not head_syntax:
            head_undef = undefined_diags(head, target)
            base_keys = set()
            if base is not None:
                for d in undefined_diags(base, target):
                    base_keys.add(d["message"])
            for d in head_undef:
                if d["message"] not in base_keys:
                    diagnostics.append(d)
        # Existing-test differential: base green, head red with a real
        # failure (not an import error) mentioning the target module.
        base_tests = run_tests("base")
        if base_tests and base_tests["ok"] and base_tests["ran"] > 0:
            head_tests = run_tests("head")
            if head_tests and not head_tests["ok"] and head_tests["ran"] > 0:
                out = head_tests["out"]
                module = os.path.splitext(os.path.basename(target))[0]
                if "FAIL:" in out and "ImportError" not in out and "ModuleNotFoundError" not in out \
                        and (module in out or os.path.basename(target) in out):
                    diagnostics.append({
                        "tool": "python_existing_tests", "file": target,
                        "line": cfg.get("finding_line") or 0,
                        "message": "existing tests pass on base and fail on head (%d tests)" % head_tests["ran"]})
    print("STATIC_JSON:" + json.dumps({"diagnostics": diagnostics}))

try:
    main()
except Exception as exc:
    print("STATIC_JSON:" + json.dumps({"diagnostics": [], "error": "static script error: " + type(exc).__name__}))
`

const staticNodeScript = `
import fs from "node:fs";
import vm from "node:vm";

function load(side, target) {
  const path = side + "/" + target;
  if (!fs.existsSync(path)) return null;
  return fs.readFileSync(path, "utf8");
}

function syntaxDiag(source, target) {
  if (/^\s*(import|export)\s/m.test(source)) return null; // module syntax: not decidable here
  try {
    new vm.Script(source, { filename: target });
    return null;
  } catch (err) {
    let line = 0;
    const match = String(err.stack || "").match(/:(\d+)(?::\d+)?\n/);
    if (match) line = parseInt(match[1], 10);
    return { tool: "js_syntax", file: target, line, message: "syntax error: " + String(err.message || err).slice(0, 160) };
  }
}

try {
  const cfg = JSON.parse(fs.readFileSync("__mergevet_static_config__.json", "utf8"));
  const head = load("head", cfg.target);
  const base = load("base", cfg.target);
  if (base === null && !cfg.base_absent) {
    console.log("STATIC_JSON:" + JSON.stringify({ diagnostics: [], error: "base target was not staged; static differential is inconclusive" }));
    process.exit(0);
  }
  const diagnostics = [];
  if (head !== null) {
    const headDiag = syntaxDiag(head, cfg.target);
    const baseDiag = base !== null ? syntaxDiag(base, cfg.target) : null;
    if (headDiag && !baseDiag) diagnostics.push(headDiag);
  }
  console.log("STATIC_JSON:" + JSON.stringify({ diagnostics }));
} catch (err) {
  console.log("STATIC_JSON:" + JSON.stringify({ diagnostics: [], error: "static script error: " + String(err && err.name || err) }));
}
`
