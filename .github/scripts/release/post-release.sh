#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
# post-release.sh: the follow-up branch for develop after vX.Y.Z is tagged
# (server/docs/rfcs/RFC-037 §4.2).
#
#   post-release.sh --version vX.Y.Z [--mode train|hotfix]
#                   [--push] [--remote origin] [--develop develop] [--main main]
#                   [--repo DIR]
#
# Builds chore/post-release-vX.Y.Z from develop with main (the tag) merged in
# by a real merge, for a train and a hotfix alike. The merge makes the tag an
# ancestor of develop, so `git pull` fetches it, dev builds see it (RFC-037
# §3.3) and the next cut has nothing on main to drop.
#
# What lands on develop is main's side minus what never belongs there:
#   - server/deploy/VERSION (the install version lives on the release branch and
#     main only; develop's state of the file is kept);
#   - a changelog fragment that develop already folded into server/CHANGELOG.md
#     (its heading is there), so a released entry is not listed twice.
# A train normally changes no file (its tree is develop's plus the version
# file). A hotfix whose picks are on develop already changes no file either;
# one that carries a fix develop lacks (picked from an open PR, or adapted
# while backporting) brings it to develop here instead of dropping it.
#
# Then it settles the release's changelog fragments in a second commit. A tag
# cut by cut-release.sh already carries its "## vX.Y.Z" section (the merge
# brings it), so only the fragments are deleted (changelog.py release
# --if-missing). When the section is missing (a tag cut before that, or a
# hotfix whose back-merge kept develop's tree with -s ours) it is folded now
# (server/scripts/changelog.py release --ref TAG --since-previous TAG).
# Fragments an earlier release folded, whose follow-up never merged, are
# deleted in the same commit (--drop-folded: only word-for-word matches).
#
# Prints KEY=VALUE lines: BRANCH, HEAD, CHANGED (files the merge changed
# against develop, not counting the fold), FOLDED (fragments folded). Exit 3 when the merge conflicts: nothing is pushed, CONFLICTS
# lists the files and MAIN_ONLY the main commits develop has no equivalent of,
# so the caller can ask for a hand-made back-merge.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$HERE/lib.sh"

VERSION=""
MODE="train"
PUSH=0
REMOTE="origin"
DEVELOP="develop"
MAIN="main"
REPO="."
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift ;;
    --mode) MODE="$2"; shift ;;
    --push) PUSH=1 ;;
    --remote) REMOTE="$2"; shift ;;
    --develop) DEVELOP="$2"; shift ;;
    --main) MAIN="$2"; shift ;;
    --repo) REPO="$2"; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

die() { echo "REFUSING: $*" >&2; exit 1; }
g() { git -C "$REPO" "$@"; }

rel_is_version "$VERSION" || { echo "--version must be vX.Y.Z, got '$VERSION'" >&2; exit 2; }
[[ "$MODE" == train || "$MODE" == hotfix ]] || { echo "--mode must be train or hotfix" >&2; exit 2; }
BRANCH="chore/post-release-$VERSION"

g fetch --quiet --tags "$REMOTE" "+refs/heads/$DEVELOP:refs/remotes/$REMOTE/$DEVELOP" "+refs/heads/$MAIN:refs/remotes/$REMOTE/$MAIN"
dev_ref="refs/remotes/$REMOTE/$DEVELOP"
g rev-parse -q --verify "refs/tags/$VERSION" >/dev/null || die "tag $VERSION does not exist; tag first"
if g ls-remote --exit-code --heads "$REMOTE" "$BRANCH" >/dev/null 2>&1; then
  die "$REMOTE/$BRANCH already exists"
fi

worktree="$(mktemp -d)"
cleanup() {
  g worktree remove --force "$worktree" >/dev/null 2>&1 || true
  rm -rf "$worktree"
}
trap cleanup EXIT
g branch -f "$BRANCH" "$dev_ref" >/dev/null
g worktree add --quiet "$worktree" "$BRANCH"
w() { git -C "$worktree" -c user.name="${GIT_AUTHOR_NAME:-openctem-release}" -c user.email="${GIT_AUTHOR_EMAIL:-release@openctem.invalid}" "$@"; }

if g merge-base --is-ancestor "refs/tags/$VERSION" "$dev_ref"; then
  echo "note: $VERSION is already an ancestor of $DEVELOP; nothing to merge" >&2
  exit 0
fi

ours=0
if ! w merge --no-ff --no-commit "refs/tags/$VERSION" >/dev/null 2>&1; then
  conflicts="$(w diff --name-only --diff-filter=U | paste -sd' ' -)"
  w merge --abort >/dev/null 2>&1 || true
  [[ -n "$conflicts" ]] || die "merging $VERSION into $DEVELOP failed"
  # Main commits with no patch-equivalent on develop (git cherry compares
  # patch-ids), minus the release's own version commit, which only touches
  # the install version file develop never carries.
  main_only_full=()
  while IFS= read -r c; do
    [[ -n "$c" ]] || continue
    others="$(g diff-tree --no-commit-id --name-only -r "$c" | grep -vxF -- "$VERSION_FILE" || true)"
    [[ -z "$others" ]] && continue
    # A pick made with -x names its origin: on develop means already there.
    origin="$(g log -1 --format=%B "$c" | sed -n 's/^(cherry picked from commit \([0-9a-f]\{40\}\))$/\1/p' | tail -n 1)"
    if [[ -n "$origin" ]] && g merge-base --is-ancestor "$origin" "$dev_ref" 2>/dev/null; then continue; fi
    main_only_full+=("$c")
  done < <(g cherry "$dev_ref" "refs/tags/$VERSION" | sed -n 's/^+ //p')
  if [[ "$MODE" == hotfix && ${#main_only_full[@]} -eq 0 ]]; then
    # Every picked change is on develop already (same patch-id): the
    # conflicts are only version files. Record the tag as a parent and keep
    # develop's tree.
    w merge -s ours --no-ff --no-edit "refs/tags/$VERSION" -m "chore(release): merge $VERSION back into $DEVELOP

Makes the release tag an ancestor of $DEVELOP. Every change picked into
$VERSION is on $DEVELOP already (verified by patch-id), so -s ours keeps
$DEVELOP's tree and only records the tag as a parent. Generated by
.github/scripts/release/post-release.sh." >/dev/null || die "-s ours merge of $VERSION failed"
    ours=1
  else
    main_only="$(printf '%s\n' "${main_only_full[@]:-}" | cut -c1-12 | paste -sd' ' -)"
    echo "REFUSING: merging $VERSION into $DEVELOP conflicts; merge $MAIN back by hand (a merge commit, never a squash)" >&2
    echo "CONFLICTS=$conflicts"
    echo "MAIN_ONLY=$main_only"
    exit 3
  fi
fi

if [[ $ours -eq 0 ]]; then
# The install version never lands on develop: keep develop's state of it.
if g cat-file -e "$dev_ref:$VERSION_FILE" 2>/dev/null; then
  w checkout "$dev_ref" -- "$VERSION_FILE"
else
  w rm --quiet --cached --ignore-unmatch -- "$VERSION_FILE" >/dev/null
  rm -f "$worktree/$VERSION_FILE"
fi
# A fragment develop already folded into the changelog is released: drop it.
changelog="server/CHANGELOG.md"
while IFS= read -r path; do
  [[ "$path" == server/changelog.d/*.md ]] || continue
  heading="$(head -n 1 "$worktree/$path")"
  [[ "$heading" == "### "* ]] || continue
  if grep -qxF -- "$heading" < <(g show "$dev_ref:$changelog" 2>/dev/null); then
    w rm --quiet -f -- "$path"
    echo "note: $path is already in $changelog; not re-added" >&2
  fi
done < <(w diff --cached --no-renames --name-only --diff-filter=A "$dev_ref")

w commit --quiet --no-edit -m "chore(release): merge $VERSION back into $DEVELOP

Makes the release tag an ancestor of $DEVELOP (it lives on $MAIN), so a pull
fetches it and the next release branch has nothing on $MAIN to drop. A real
merge: a fix made for the release and missing on $DEVELOP lands here. The
install version ($VERSION_FILE) and changelog fragments $DEVELOP already
folded are not carried." || die "committing the merge of $VERSION failed"
fi
w merge-base --is-ancestor "refs/tags/$VERSION" HEAD || die "$VERSION is not an ancestor after the merge"
# The changelog section the tag carries is not a change to review.
CHANGED="$(w diff --name-only "$dev_ref" HEAD | grep -vxF -- server/CHANGELOG.md | paste -sd' ' - || true)"

# Fold the release's changelog fragments (in the tag's tree, not in the
# previous release's) into server/CHANGELOG.md, in a commit of its own, so
# no release's notes stay unfolded. Fragments merged into develop after the
# cut stay for the next release. CHANGED above is only what the merge brought.
FOLDED=0
cl="$worktree/server/scripts/changelog.py"
if [[ -f "$cl" ]]; then
  tag_date="$(g log -1 --format=%cs "refs/tags/$VERSION^{commit}")"
  # A failed fold never blocks the back-merge: the branch is pushed without
  # it and the fragments wait (server/changelog.d/README.md, "At release").
  if fold_out="$(python3 "$cl" release "$VERSION" --ref "refs/tags/$VERSION" --since-previous "$VERSION" --date "$tag_date" --if-missing --drop-folded 2>&1)"; then
    FOLDED="$(sed -n 's/^folded \([0-9]*\) fragment.*/\1/p; s/^section for .* is already in CHANGELOG.md; removed \([0-9]*\) fragment.*/\1/p' <<<"$fold_out")"
  else
    echo "warning: folding the changelog fragments of $VERSION failed; fold them by hand: $fold_out" >&2
    w checkout -- server/CHANGELOG.md server/changelog.d 2>/dev/null || true
  fi
  w add -A -- server/CHANGELOG.md server/changelog.d
  if ! w diff --cached --quiet; then
    w commit --quiet -m "chore(changelog): fold the $VERSION fragments into server/CHANGELOG.md

Generated by .github/scripts/release/post-release.sh with server/scripts/changelog.py
release $VERSION --ref $VERSION --since-previous $VERSION --drop-folded." || die "committing the changelog fold failed"
  fi
fi

HEAD_SHA="$(w rev-parse HEAD)"
if [[ $PUSH -eq 1 ]]; then
  w push --quiet "$REMOTE" "HEAD:refs/heads/$BRANCH"
  echo "pushed $BRANCH" >&2
fi
echo "BRANCH=$BRANCH"
echo "HEAD=$HEAD_SHA"
echo "CHANGED=$CHANGED"
echo "FOLDED=${FOLDED:-0}"
