#!/usr/bin/env bash
# Publish the current tree to the public mirror as one squashed commit.
#
# The private origin keeps full history; the mirror gets a snapshot of
# tracked files per release, so nothing from history (authors, messages,
# removed files) ever reaches it. Rationale that would otherwise live in
# commit messages belongs in docs/decisions.md (see README § Maintaining).
#
# Usage: scripts/publish.sh [-m "message"] [--dry-run] [--skip-tests]
#
# Environment (all optional):
#   PUBLISH_REMOTE   mirror URL   (default: the Repository URL in pyproject.toml)
#   PUBLISH_DIR      persistent clone of the mirror
#                    (default: ~/.cache/sumologic-mcp-publish)
#   PUBLISH_PATTERNS file of case-insensitive words that must not appear in
#                    the published tree, one per line, matched on word
#                    boundaries. Keep it OUTSIDE the repository.
#                    (default: ~/.config/sumologic-mcp-publish/patterns.txt;
#                    skipped with a warning if absent)
#   PUBLISH_NAME / PUBLISH_EMAIL  author identity for mirror commits
#                    (default: whatever the mirror clone has configured;
#                    use a noreply address, never a corporate one)
set -euo pipefail

msg=""; dry_run=0; skip_tests=0
while [ $# -gt 0 ]; do
  case "$1" in
    -m) msg="$2"; shift 2 ;;
    --dry-run) dry_run=1; shift ;;
    --skip-tests) skip_tests=1; shift ;;
    -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

src="$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)"
cd "$src"
remote="${PUBLISH_REMOTE:-$(sed -n 's/^Repository = "\(.*\)"/\1/p' pyproject.toml)}"
mirror="${PUBLISH_DIR:-$HOME/.cache/sumologic-mcp-publish}"
patterns="${PUBLISH_PATTERNS:-$HOME/.config/sumologic-mcp-publish/patterns.txt}"
[ -n "$remote" ] || { echo "no PUBLISH_REMOTE and no Repository URL in pyproject.toml" >&2; exit 2; }

say() { printf '\033[1m==> %s\033[0m\n' "$*"; }
die() { echo "publish: $*" >&2; exit 1; }

# 1. Source must be committed: the snapshot is taken from HEAD, not the
#    working tree, so uncommitted edits would silently be left out.
[ -z "$(git status --porcelain)" ] || die "working tree has uncommitted changes; commit or stash first"
src_sha="$(git rev-parse --short HEAD)"

# 2. Gates on the source.
if [ "$skip_tests" -eq 0 ]; then
  say "pytest"; uv run pytest -q 2>&1 | tail -1
  say "pyright"; uv run pyright 2>&1 | grep -E "[0-9]+ errors?," || true
fi

# 3. Fresh mirror checkout.
if [ ! -d "$mirror/.git" ]; then
  say "cloning mirror into $mirror"; git clone -q "$remote" "$mirror"
fi
git -C "$mirror" fetch -q origin
default_branch="$(git -C "$mirror" symbolic-ref --short refs/remotes/origin/HEAD 2>/dev/null | sed 's|^origin/||')"
default_branch="${default_branch:-main}"
git -C "$mirror" checkout -q "$default_branch"
git -C "$mirror" reset -q --hard "origin/$default_branch"
[ -n "${PUBLISH_NAME:-}" ]  && git -C "$mirror" config user.name  "$PUBLISH_NAME"
[ -n "${PUBLISH_EMAIL:-}" ] && git -C "$mirror" config user.email "$PUBLISH_EMAIL"
author_email="$(git -C "$mirror" config user.email || true)"
case "$author_email" in
  *users.noreply.github.com|*noreply*) ;;
  "") die "mirror clone has no user.email; set PUBLISH_EMAIL to a noreply address" ;;
  *) die "mirror user.email '$author_email' is not a noreply address; set PUBLISH_EMAIL" ;;
esac

# 4. Replace the mirror's tracked files with a snapshot of source HEAD.
say "snapshotting $src_sha into mirror"
git -C "$mirror" ls-files -z | (cd "$mirror" && xargs -0 rm -f)
find "$mirror" -mindepth 1 -type d -empty -not -path '*/.git*' -delete
git -C "$src" archive HEAD | tar -x -C "$mirror"
git -C "$mirror" add -A

if git -C "$mirror" diff --cached --quiet; then
  say "mirror already matches $src_sha; nothing to publish"; exit 0
fi

# 5. Scans run on the mirror tree, i.e. exactly what would be pushed.
say "gitleaks"
gitleaks dir "$mirror" --no-banner --exit-code 1 >/dev/null 2>&1 || die "gitleaks found a secret in the publish tree"
if [ -f "$patterns" ]; then
  say "pattern scan ($(wc -l < "$patterns" | tr -d ' ') patterns)"
  # This script is excluded: its fixed-regex line necessarily spells out
  # the shapes it hunts for. gitleaks and the fixed scan still cover it.
  hits="$(grep -rniw -f "$patterns" --exclude-dir=.git --exclude=uv.lock --exclude=publish.sh "$mirror" || true)"
  [ -z "$hits" ] || { echo "$hits" | sed "s|^$mirror/||" | head -20; die "pattern scan hit; fix the source and re-run"; }
else
  echo "warning: no pattern file at $patterns; only gitleaks ran" >&2
fi
say "fixed-regex scan"
# scan <label> <regex> <allow-regex>: lines matching <regex> whose matched
# token does not match <allow-regex> are reported.
scan() {
  local label="$1" re="$2" allow="$3" found
  found="$(grep -rnoE -e "$re" --exclude-dir=.git --exclude=uv.lock --exclude=publish.sh "$mirror" \
           | awk -F: -v allow="$allow" '{ tok=$0; sub(/^[^:]*:[^:]*:/, "", tok); if (allow == "" || tok !~ allow) print }' || true)"
  [ -z "$found" ] || { echo "$found" | sed "s|^$mirror/||" | head -20; die "$label scan hit; fix the source and re-run"; }
}
scan "ticket number"  'CS0[0-9]{6}|INC[0-9]{7}|RITM[0-9]{7}|SCTASK[0-9]{7}|CSTASK[0-9]{7}' ''
# Sumo access IDs are "su" + 12 mixed-case alphanumerics; plain lowercase
# words of that length ("subdirectories") are not IDs.
scan "access id"      '\bsu[A-Za-z0-9]{12}\b' '^su[a-z]{12}$'
scan "signature"      'sig=[A-Za-z0-9%_-]{20,}' ''
scan "email"          '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' \
                      'example\.|noreply|\.invalid$|@x\.com$|@company\.com$|onmicrosoft\.com$'

# 6. Commit and push.
if [ -z "$msg" ]; then
  last_src="$(git -C "$mirror" log -1 --format=%B | sed -n 's/^Source-Commit: //p' | head -1)"
  msg="Sync from private origin at $src_sha"
  if [ -n "$last_src" ] && git cat-file -e "$last_src^{commit}" 2>/dev/null; then
    subjects="$(git log --format='- %s' "$last_src..HEAD" | grep -v '^- Co-Authored-By' || true)"
    [ -z "$subjects" ] || msg="$msg"$'\n\n'"$subjects"
  fi
fi
msg="$msg"$'\n\n'"Source-Commit: $(git rev-parse HEAD)"
# The message itself is published too.
echo "$msg" | grep -qiw -f "$patterns" 2>/dev/null && die "commit message hits the pattern file; pass -m"

say "commit"
git -C "$mirror" commit -q -F - <<<"$msg"
git -C "$mirror" --no-pager show --stat --format='%h %an <%ae>%n%B' HEAD | head -40

if [ "$dry_run" -eq 1 ]; then
  say "dry run: not pushing. Mirror clone left at $mirror on a local commit; next run resets it."
  exit 0
fi
say "push"
git -C "$mirror" push -q origin "$default_branch"
echo "published $src_sha -> $remote"
