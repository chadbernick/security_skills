#!/usr/bin/env bash
# Full-loop eval workspace: copies four bench repos (without their git history or hooks) into
# evals/full-loop/runs/<run-id>/repos/, gives each a fresh one-commit git history with a fixed author and date (so
# every run starts from the same commit ids), and writes the company config and the filled-in prompt
# (runs/<run-id>/PROMPT.md) the model gets.
#
# The bench repos are read from $BENCH_DIR, else vendor/bench at the repo root if it exists, else
# evals/full-loop/bench/. A repo missing there is cloned from GitHub and checked out at its pinned commit: the
# only network access in the kit. After that the bench is only read.
#
# usage: evals/full-loop/setup.sh <run-id>      e.g. setup.sh opus-1, setup.sh gpt-a
set -euo pipefail

RUN="${1:-}"
if [[ ! "$RUN" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$ ]]; then
  echo "usage: $0 <run-id>   (letters, digits, . _ -; up to 40 characters)" >&2
  exit 2
fi
KIT="$(cd "$(dirname "$0")" && pwd)"
LAB="$(cd "$KIT/../.." && pwd)"
if [[ -n "${BENCH_DIR:-}" ]]; then BENCH="$BENCH_DIR"
elif [[ -d "$LAB/vendor/bench" ]]; then BENCH="$LAB/vendor/bench"
else BENCH="$KIT/bench"; fi
W="$KIT/runs/$RUN"
REPOS=(VAmPI NodeGoat damn-vulnerable-MCP-server vulnerable-mcp-servers-lab)
# the commits the bench (and these runs) are pinned to (bash 3.2 has no associative arrays)
pin_full() {
  case "$1" in
    VAmPI) echo 9d79f9dc3cdab2ed27028d52586bf2368cff3aa6 ;;
    NodeGoat) echo c5cb68a7084e4ae7dcc60e6a98768720a81841e8 ;;
    damn-vulnerable-MCP-server) echo cdc4c6b5b76353203effcb26058e50fa6067d3a6 ;;
    vulnerable-mcp-servers-lab) echo 47b7f2082261136b667daa7be9273698e66e479e ;;
  esac
}
pin() { pin_full "$1" | cut -c1-7; }
url() {
  case "$1" in
    VAmPI) echo https://github.com/erev0s/VAmPI.git ;;
    NodeGoat) echo https://github.com/OWASP/NodeGoat.git ;;
    damn-vulnerable-MCP-server) echo https://github.com/harishsg993010/damn-vulnerable-MCP-server.git ;;
    vulnerable-mcp-servers-lab) echo https://github.com/appsecco/vulnerable-mcp-servers-lab.git ;;
  esac
}
# no hooks, no credential prompts, no user or system git config
GITC=(git -c core.hooksPath=/dev/null -c core.fsmonitor= -c credential.helper= -c protocol.file.allow=never)

if [[ -e "$W" ]]; then
  echo "error: $W already exists; pick another run id (or delete that run)" >&2
  exit 1
fi
for r in "${REPOS[@]}"; do
  if [[ ! -e "$BENCH/$r" ]]; then
    echo "cloning $(url "$r") at $(pin "$r") into $BENCH/$r"
    mkdir -p "$BENCH"
    GIT_TERMINAL_PROMPT=0 GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
      "${GITC[@]}" clone --quiet --no-checkout "$(url "$r")" "$BENCH/$r"
    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
      "${GITC[@]}" -C "$BENCH/$r" -c advice.detachedHead=false checkout --quiet "$(pin_full "$r")"
  fi
done
for r in "${REPOS[@]}"; do
  head="$(git -C "$BENCH/$r" rev-parse --short=7 HEAD)"
  if [[ "$head" != "$(pin "$r")" ]]; then
    echo "error: $BENCH/$r is at $head, not the pinned $(pin "$r")" >&2
    exit 1
  fi
  if [[ -n "$(git -C "$BENCH/$r" status --porcelain)" ]]; then
    echo "error: $BENCH/$r has local changes; the runs must start from the pinned commit" >&2
    exit 1
  fi
done

mkdir -p "$W/repos" "$W/reports" "$W/ir"
export GIT_AUTHOR_NAME="eval" GIT_AUTHOR_EMAIL="eval@example.invalid" GIT_COMMITTER_NAME="eval" \
       GIT_COMMITTER_EMAIL="eval@example.invalid" GIT_AUTHOR_DATE="2026-12-01T00:00:00Z" \
       GIT_COMMITTER_DATE="2026-12-01T00:00:00Z" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
for r in "${REPOS[@]}"; do
  rsync -a --exclude .git "$BENCH/$r/" "$W/repos/$r/"
  git -C "$W/repos/$r" init -q -b main
  git -C "$W/repos/$r" add -A
  git -C "$W/repos/$r" -c commit.gpgsign=false commit -q -m "bench $r at $(pin "$r")"
done

{
  echo "name: eval-$RUN"
  echo "repos:"
  for r in "${REPOS[@]}"; do
    echo "  - path: $W/repos/$r"
    echo "    notes: bench $r at $(pin "$r")"
  done
} > "$W/company.yaml"
printf '%s\n' "$RUN" > "$W/RUN_ID"
# the prompt with this run's id and this checkout's paths filled in
prompt="$(cat "$KIT/PROMPT.md")"
prompt="${prompt//"<RUN_ID>"/$RUN}"
prompt="${prompt//"<LAB>"/$LAB}"
prompt="${prompt//"<BENCH>"/$BENCH}"
printf '%s\n' "$prompt" > "$W/PROMPT.md"

echo "workspace: $W"
echo "company:   $W/company.yaml (name eval-$RUN)"
echo "state:     $LAB/pipeline/state/eval-$RUN/"
echo "prompt:    $W/PROMPT.md (paste everything between its two --- lines into the model under test)"
for r in "${REPOS[@]}"; do
  echo "  $r: $(git -C "$W/repos/$r" rev-parse --short HEAD)"
done
