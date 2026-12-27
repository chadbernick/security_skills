# Regression tests: keeping a fix from coming back

As of: 2026-12-27
Bucket: key-exchange

Local addition (not upstream). A post-quantum fix is a setting, and settings come back: a copied config with the old curve list, a base image pinned again for an unrelated reason, `GODEBUG=tlsmlkem=0` added while debugging a middlebox.

## Detect

- Which findings were fixed in this change: the plan's item fingerprints, or `scan.py --baseline OLD.jsonl` showing them resolved.

## Check

- Is `scan.py --mode pr --diff origin/main...HEAD` in CI? It fails on new high findings on changed lines and flags an edited `.pq-migrate-ignore.json`.
- Does a deploy step probe the endpoint? A repo check can't see a load balancer changed by hand.

## Fix

1. `local` Add the PR gate: `python3 scan.py --repo . --mode pr --diff origin/main...HEAD --ignore <the base branch's ignore file>`.
2. `local` After each deploy, run `probe.py --probe --host <your endpoint> --out probe.jsonl` and fail the job unless every record is `pq`. Probing is a network action: run it from CI against your own hosts only.
3. `local` For clients, `probe.py --client-check <runtime>` in the image's test stage shows the first key share without any network.

## Verify

A test branch that reintroduces the old line fails the PR gate.

## Quiet failures

- A suppression added in the same pull request: pass `--ignore` from the base branch, never the PR's copy.
