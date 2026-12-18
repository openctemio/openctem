#!/usr/bin/env bash
# Tests for the changelog section a release carries: cut-release.sh folds the
# release's fragments into server/CHANGELOG.md (train and hotfix), refuses a
# cut that would publish a version without its section or build on a develop
# that lacks the previous release's, tag-release.sh refuses to tag a tree
# without the section, and post-release.sh brings the section to develop and
# deletes the fragments without folding twice.
# shellcheck source-path=SCRIPTDIR
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=testlib.sh
source "$HERE/testlib.sh"
CUT="$RELEASE_DIR/cut-release.sh"
TAG="$RELEASE_DIR/tag-release.sh"
POST="$RELEASE_DIR/post-release.sh"
REPO_ROOT="$(cd "$RELEASE_DIR/../../.." && pwd)"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
scenario "$tmp"
w="$tmp/work"
stub_release_lists "$tmp/stub"

# develop gains the changelog tooling, a CHANGELOG with the last release's
# section missing, and two fragments (v0.2.0's tree has none of them).
git -C "$w" switch -q develop
mkdir -p "$w/server/scripts" "$w/server/changelog.d"
cp "$REPO_ROOT/server/scripts/changelog.py" "$w/server/scripts/changelog.py"
printf '# Changelog\n\n## Unreleased\n\nnote\n\n## v0.1.0 (2026-01-01)\n\n- old\n' >"$w/server/CHANGELOG.md"
printf '# readme\n' >"$w/server/changelog.d/README.md"
printf '### Added: alpha thing\n\n- alpha\n- Docs: none (test)\n' >"$w/server/changelog.d/alpha.md"
printf '### Fixed: beta thing\n\n- beta\n- Docs: none (test)\n' >"$w/server/changelog.d/beta.md"
git -C "$w" add -A && git -C "$w" commit -q -m "feat: changelog tooling and two fragments"
git -C "$w" push -q origin develop
dev="$(git -C "$w" rev-parse develop)"

# --- a train on a develop without the last release's section is refused -------
out="$(bash "$CUT" --repo "$w" --version v0.3.0 --sha "$dev" 2>&1)"; rc=$?
assert_eq "train without the last section: refused" 1 "$rc"
assert_contains "train without the last section: names the release" "no section for the last release v0.2.0" "$out"
assert_rc "train without the last section: no branch left" 1 git -C "$w" rev-parse -q --verify refs/heads/release/v0.3.0

printf '\n## v0.2.0 (2026-01-02)\n\n- the previous release\n' >>"$w/server/CHANGELOG.md"
git -C "$w" commit -qam "docs: the v0.2.0 section" && git -C "$w" push -q origin develop
dev="$(git -C "$w" rev-parse develop)"

# --- the train folds exactly its fragments, keeps the files ---------------------
printf '{"alpha.md": ["notes:migration"]}\n' >"$tmp/labels.json"
out="$(bash "$CUT" --repo "$w" --version v0.3.0 --sha "$dev" --fragment-labels "$tmp/labels.json" --push 2>"$tmp/err")"; rc=$?
assert_eq "train: exit 0 ($(cat "$tmp/err"))" 0 "$rc"
head="$(sed -n 's/^HEAD=//p' <<<"$out")"
log="$(git -C "$w" show "$head:server/CHANGELOG.md")"
assert_contains "train: the section is there" "## v0.3.0 ($(date -u +%F))" "$log"
assert_contains "train: with the first fragment" "### Added: alpha thing" "$log"
assert_contains "train: and the second" "### Fixed: beta thing" "$log"
assert_eq "train: one section" 1 "$(grep -c '^## v0.3.0 (' <<<"$log")"
assert_contains "train: older sections stay" "## v0.2.0 (2026-01-02)" "$log"
assert_eq "train: the fragment files stay in the tag's tree" "README.md alpha.md beta.md" \
  "$(git -C "$w" ls-tree --name-only "$head" server/changelog.d/ | xargs -n1 basename | paste -sd' ' -)"
assert_eq "train: tree is develop's plus VERSION and the changelog" "server/CHANGELOG.md server/deploy/VERSION" \
  "$(git -C "$w" diff --name-only "$dev" "$head" | paste -sd' ' -)"
assert_rc "train: has-section agrees" 0 env CHANGELOG_ROOT="$w" python3 "$w/server/scripts/changelog.py" has-section v0.3.0 --ref "$head"
assert_rc "train: has-section refuses a missing one" 1 env CHANGELOG_ROOT="$w" python3 "$w/server/scripts/changelog.py" has-section v0.9.0 --ref "$head"

# --- a fragment that does not validate refuses the cut --------------------------
git -C "$w" branch -q -D release/v0.3.0
git -C "$w" push -q origin :refs/heads/release/v0.3.0
git -C "$w" switch -q develop
printf '### Bogus: not a category\n\n- x\n' >"$w/server/changelog.d/bad.md"
git -C "$w" add -A && git -C "$w" commit -q -m "chore: bad fragment"
bad="$(git -C "$w" rev-parse HEAD)"
out="$(bash "$CUT" --repo "$w" --version v0.3.0 --sha "$bad" 2>&1)"; rc=$?
assert_eq "bad fragment: refused" 1 "$rc"
assert_contains "bad fragment: says the fold failed" "folding the changelog fragments of v0.3.0 failed" "$out"
assert_rc "bad fragment: no branch left" 1 git -C "$w" rev-parse -q --verify refs/heads/release/v0.3.0
git -C "$w" reset -q --hard "$dev"

# --- the release PR merges, the tag is cut, post-release does not fold twice -----
out="$(bash "$CUT" --repo "$w" --version v0.3.0 --sha "$dev" --push 2>"$tmp/err")"; head="$(sed -n 's/^HEAD=//p' <<<"$out")"
git -C "$w" switch -q main
git -C "$w" merge -q --no-ff -m "chore(release): v0.3.0" "$head"
merge="$(git -C "$w" rev-parse HEAD)"
git -C "$w" push -q origin main
out="$(bash "$TAG" --repo "$w" --version v0.3.0 --commit "$merge" --release-head "$head" --push 2>&1)"; rc=$?
assert_eq "tag: a tree with its section is tagged ($out)" 0 "$rc"
git -C "$w" switch -q develop
out="$(bash "$POST" --repo "$w" --version v0.3.0 --mode train 2>"$tmp/err")"; rc=$?
assert_eq "post-release: exit 0 ($(cat "$tmp/err"))" 0 "$rc"
ph="$(sed -n 's/^HEAD=//p' <<<"$out")"
assert_eq "post-release: the section is not a change to review" "" "$(sed -n 's/^CHANGED=//p' <<<"$out")"
assert_eq "post-release: FOLDED counts the fragments it deleted" 2 "$(sed -n 's/^FOLDED=//p' <<<"$out")"
plog="$(git -C "$w" show "$ph:server/CHANGELOG.md")"
assert_eq "post-release: develop has the section once" 1 "$(grep -c '^## v0.3.0 (' <<<"$plog")"
assert_eq "post-release: the released fragments are deleted" "README.md" \
  "$(git -C "$w" ls-tree --name-only "$ph" server/changelog.d/ | xargs -n1 basename | paste -sd' ' -)"
assert_eq "post-release: the section is the cut's own" "$(git -C "$w" show "$head:server/CHANGELOG.md" | sed -n '/^## v0.3.0 (/,/^## v0.2.0/p')" \
  "$(sed -n '/^## v0.3.0 (/,/^## v0.2.0/p' <<<"$plog")"

# --- the tag guard: a tree without its section is not tagged --------------------
git -C "$w" switch -q main
printf 'v0.9.0\n' >"$w/server/deploy/VERSION"
git -C "$w" add -A && git -C "$w" commit -q -m "chore(release): v0.9.0 without a section"
nosec="$(git -C "$w" rev-parse HEAD)"
git -C "$w" push -q origin main
out="$(bash "$TAG" --repo "$w" --version v0.9.0 --commit "$nosec" --release-head "$nosec" 2>&1)"; rc=$?
assert_eq "tag: a tree without its section is refused" 1 "$rc"
assert_contains "tag: says why" "no section for v0.9.0" "$out"
assert_rc "tag: nothing tagged" 1 git -C "$w" rev-parse -q --verify refs/tags/v0.9.0

# --- hotfix: only the picked fragments, on the tag's own tree -------------------
git -C "$w" reset -q --hard "$merge"
git -C "$w" push -q -f origin main
git -C "$w" switch -q develop
printf '### Fixed: hot thing\n\n- hot\n- Docs: none (test)\n' >"$w/server/changelog.d/hot.md"
git -C "$w" add -A && git -C "$w" commit -q -m "fix(api): hot thing"
pick="$(git -C "$w" rev-parse HEAD)"
git -C "$w" push -q origin develop
out="$(bash "$CUT" --repo "$w" --version v0.3.1 --mode hotfix --picks "$pick" 2>"$tmp/err")"; rc=$?
assert_eq "hotfix: exit 0 ($(cat "$tmp/err"))" 0 "$rc"
hhead="$(sed -n 's/^HEAD=//p' <<<"$out")"
hlog="$(git -C "$w" show "$hhead:server/CHANGELOG.md")"
assert_contains "hotfix: its section" "## v0.3.1 (" "$hlog"
assert_contains "hotfix: the picked fragment" "### Fixed: hot thing" "$(sed -n '/^## v0.3.1 (/,/^## v0.3.0 (/p' <<<"$hlog")"
assert_not_contains "hotfix: not the earlier release's fragments" "alpha thing" "$(sed -n '/^## v0.3.1 (/,/^## v0.3.0 (/p' <<<"$hlog")"
assert_contains "hotfix: the earlier section stays" "## v0.3.0 (" "$hlog"

finish
