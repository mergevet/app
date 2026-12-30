# Tandem MergeVet + CodeRabbit learning loop

Every local review gate run records both reviewers on the same diff and
learns from the difference. CodeRabbit is the second reviewer; MergeVet is
the product. A bug CodeRabbit finds and MergeVet misses is a measured
MergeVet defect with a root cause, not an anecdote.

## Run

```bash
python3 tools/tandem-review/tandem_review.py --base HEAD~1
```

Runs `mergevet review --committed <base> --json` and
`coderabbit review --agent --fresh --base-commit <base>` on the same
`base..HEAD` diff, then writes `.tandem/report-<stamp>.{json,md}`,
`.tandem/latest.{json,md}`, and appends candidates to `.tandem/queue.jsonl`.
Offline replay: `--mergevet-json FILE --coderabbit-json FILE`.

## Classification

- **Both found** — matched by file, line proximity, and title overlap.
- **MergeVet only** — adjudicate: real bug CodeRabbit missed, or MergeVet
  false positive. False positives become hard-negative candidates.
- **CodeRabbit only** — a MergeVet miss. Each miss gets a root-cause
  hypothesis: `pattern_absent_in_bank`,
  `retrieval_hint_not_surfaced_or_dismissed`,
  `line_localization_or_dismissed`, or
  `severity_downgraded_or_nitpick`.
- **Neither** — changed files neither reviewer flagged.

## Learning gate

Queued candidates are `pending_adjudication` and enter the existing
adjudication and provenance gates. Nothing is auto-promoted into the bank,
and held-out data is never read or injected. Candidate IDs are content
hashes, so re-running the same diff does not duplicate the queue.

## Report

Counts first, then misses with file, line, mechanism, and root cause, then
MergeVet-only findings, then both-found. The queue count says how many new
candidates this run added.
