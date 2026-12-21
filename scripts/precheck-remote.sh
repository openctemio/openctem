#!/usr/bin/env bash
# precheck-remote.sh <base>: run the checks of precheck.sh (step 2) for the
# committed HEAD on the build host named by PRECHECK_REMOTE (an ssh alias).
# precheck.sh calls this when PRECHECK_REMOTE is set; the sync with the base
# (step 1) stays on this machine.
#
# What is checked is HEAD, i.e. exactly what the push sends, not the work tree.
# Only git objects of HEAD and <base> leave this machine (git send-pack to a
# bare repository under ~/work/precheck on the build host, which already holds
# earlier commits, so a push sends its new objects only). No untracked or
# ignored file, no environment and no credentials are sent; agent and port
# forwarding are switched off.
#
# On the build host each branch has its own clone (sharing the bare
# repository's objects), checked out at HEAD and cleaned of every untracked
# file, with <base> under the same ref name as here. web/node_modules comes
# from a shared `npm ci` keyed by the lock file. The checks then run there,
# PRECHECK_REMOTE_LANES (default 2) at a time across all pushes, with
# `precheck.sh --checks`: the same script, the same make targets, the same
# base, and the output streams back.
#
# Exit status: 0 the checks passed, 1 they failed, 3 the build host could not
# run them (unreachable, transfer or setup failed). On 3 precheck.sh runs the
# checks on this machine instead, so the push is never let through unchecked.
set -uo pipefail
base=${1:?usage: precheck-remote.sh <base>}
host=${PRECHECK_REMOTE:?PRECHECK_REMOTE is not set}
lanes=${PRECHECK_REMOTE_LANES:-2}
top=$(git rev-parse --show-toplevel)
cd "$top" || exit 3

ssh_opts=(-T -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 -o ServerAliveCountMax=4
  -o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes)
export GIT_SSH_COMMAND="ssh ${ssh_opts[*]}"

case "$base" in *[!A-Za-z0-9._/-]*) echo "precheck-remote: unsupported base name: $base" >&2; exit 3 ;; esac
case "$lanes" in '' | *[!0-9]*) lanes=2 ;; esac
head=$(git rev-parse --verify HEAD^{commit}) || exit 3
basesha=$(git rev-parse --verify "$base^{commit}") || exit 3
branch=$(git rev-parse --abbrev-ref HEAD | tr -c 'A-Za-z0-9._\n-' '_')
id="$branch-$(date +%s)-$$"
root=work/precheck

# The bare repository; an empty one is seeded from the public repository so
# the first push does not upload the whole history from here.
seed="https://github.com/${REPO:-openctemio/openctem}.git"
ssh "${ssh_opts[@]}" "$host" "mkdir -p $root && { test -d $root/repo.git || git init -q --bare $root/repo.git; } &&
  { git -C $root/repo.git rev-parse -q --verify refs/seed/develop >/dev/null ||
    timeout 600 git -C $root/repo.git fetch -q '$seed' +refs/heads/develop:refs/seed/develop || true; }" ||
  { echo "precheck-remote: build host $host not reachable" >&2; exit 3; }

# send-pack is the transfer itself, not a push to GitHub: it runs no hook.
out=$(git send-pack --force "$host:$root/repo.git" "$head:refs/pc/$id/head" "$basesha:refs/pc/$id/base" 2>&1) ||
  { printf '%s\n' "$out" >&2; echo "precheck-remote: sending $head to $host failed" >&2; exit 3; }

echo "precheck: checking $head on the build host ($lanes at a time there)"
# The build-host side. ssh joins its arguments into one command line, so each
# is quoted; they are also restricted to safe characters above. The script
# ends with 10 (checks passed) or 11 (checks failed); any other status means
# the build host could not run them.
args=$(printf ' %q' "$id" "$branch" "$head" "$basesha" "$base" "$lanes")
# shellcheck disable=SC2016
ssh "${ssh_opts[@]}" "$host" "bash -l -s --$args" <<'BOX'
set -uo pipefail
id=$1 branch=$2 head=$3 basesha=$4 base=$5 lanes=$6
root=$HOME/work/precheck
bare=$root/repo.git
cleanup() { git -C "$bare" update-ref -d "refs/pc/$id/head" 2>/dev/null; git -C "$bare" update-ref -d "refs/pc/$id/base" 2>/dev/null; }
trap cleanup EXIT
mkdir -p "$root/b" "$root/nm" "$root/lanes"
dir=$root/b/$branch
# Branch clones unused for 3 days (their lock file is touched on every run).
find "$root/b" -mindepth 1 -maxdepth 1 -name '*.lock' -mtime +3 2>/dev/null | while read -r old; do
  exec {ol}>"$old"
  flock -n "$ol" && rm -rf "${old%.lock}" "$old"
  exec {ol}>&-
done
# One run per branch at a time (its clone is reused).
exec {bl}>"$dir.lock"; flock "$bl"; touch "$dir.lock"
if [ ! -d "$dir/repo/.git" ]; then
  git clone -q --shared --no-checkout "$bare" "$dir/repo" || exit 3
fi
r=$dir/repo
git -C "$r" checkout -q -f --detach "$head" || exit 3
git -C "$r" clean -q -ffdx -e /web/node_modules || exit 3
case "$base" in
  origin/*) git -C "$r" update-ref "refs/remotes/$base" "$basesha" ;;
  *) git -C "$r" rev-parse -q --verify "$base^{commit}" >/dev/null && [ "$(git -C "$r" rev-parse "$base^{commit}")" = "$basesha" ] ||
       git -C "$r" update-ref "refs/heads/$base" "$basesha" ;;
esac || exit 3
[ "$(git -C "$r" rev-parse "$base^{commit}")" = "$basesha" ] || { echo "precheck-remote: base ref mismatch" >&2; exit 3; }

# web/node_modules: one `npm ci` per lock file, shared by every branch.
if [ -f "$r/web/package-lock.json" ]; then
  key=$(cat "$r/web/package.json" "$r/web/package-lock.json" | sha256sum | cut -c1-24)
  nm=$root/nm/$key
  if [ ! -f "$nm/ok" ]; then
    exec {nl}>"$nm.lock"; flock "$nl"
    if [ ! -f "$nm/ok" ]; then
      echo "precheck: npm ci for this lock file on the build host"
      mkdir -p "$nm/web"
      cp "$r/web/package.json" "$r/web/package-lock.json" "$nm/web/"
      (cd "$nm/web" && npm ci --no-audit --no-fund >"$nm/npm-ci.log" 2>&1) || { tail -20 "$nm/npm-ci.log"; exit 3; }
      touch "$nm/ok"
    fi
    exec {nl}>&-
  fi
  touch "$nm/ok"
  rm -rf "$r/web/node_modules"
  ln -s "$nm/web/node_modules" "$r/web/node_modules"
  # Lock files unused for 3 days.
  find "$root/nm" -mindepth 2 -maxdepth 2 -name ok -mtime +3 -printf '%h\n' 2>/dev/null |
    while read -r old; do rm -rf "$old" "$old.lock"; done
fi

# A lane: at most $lanes checks at once on the build host, whatever pushes them.
lane=""
waited=0
while [ -z "$lane" ]; do
  for i in $(seq 1 "$lanes"); do
    exec {lf}>"$root/lanes/$i"
    if flock -n "$lf"; then lane=$i; break; fi
    exec {lf}>&-
  done
  if [ -z "$lane" ]; then
    [ "$waited" = 0 ] && echo "precheck: waiting for a free lane on the build host"
    waited=1; sleep 5
  fi
done
cd "$r" || exit 3
GOWORK=off GOMAXPROCS=8 GOFLAGS=-p=8 GOMEMLIMIT=8GiB NODE_OPTIONS=--max-old-space-size=6144 \
  BASE="$base" PRECHECK_ON_BUILD_HOST=1 bash scripts/precheck.sh --checks
rc=$?
case "$rc" in 0) exit 10 ;; 1) exit 11 ;; *) echo "precheck-remote: checks ended with status $rc" >&2; exit 3 ;; esac
BOX
rc=$?
case "$rc" in
  10) exit 0 ;;
  11) exit 1 ;;
  *) echo "precheck-remote: the build host could not run the checks (status $rc)" >&2; exit 3 ;;
esac
