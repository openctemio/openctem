#!/usr/bin/env bash
# Self-test: every step of scripts/precheck.sh fails the precheck when it fails.
# The web steps once ran in one `( ... ) || fail=1` group without `set -e`, so
# only the last command's status counted. Run: bash .github/scripts/precheck.test.sh
set -euo pipefail
src=$(cd "$(dirname "$0")/../.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
git() { command git -c user.name=t -c user.email=t@example.com "$@"; }

git init -q --bare "$t/origin.git"
git init -q -b develop "$t/main"
mkdir -p "$t/main/scripts" "$t/main/server" "$t/main/web/src" "$t/main/web/scripts" "$t/main/web/node_modules" \
  "$t/main/web/src/lib/api/generated" "$t/main/web/src/config"
cp "$src/scripts/precheck.sh" "$src/scripts/web-tree-tests.sh" "$t/main/scripts/"
mkdir -p "$t/main/web/src/lib/__tests__" "$t/main/web/src/ui"
echo "readdirSync('src')" > "$t/main/web/src/ui/a.test.ts"
: > "$t/main/web/src/lib/api/generated/api.types.ts"
: > "$t/main/web/src/config/api-route-permissions.json"
printf 'package pkg\n' > "$t/main/server/old.go"
git -C "$t/main" add -A
git -C "$t/main" commit -q -m base
git -C "$t/main" remote add origin "$t/origin.git"
git -C "$t/main" push -q origin develop
git -C "$t/main" checkout -q -b feature
printf 'export const a = 1\n' > "$t/main/web/src/a.ts"
printf 'package pkg\n' > "$t/main/server/new.go"
git -C "$t/main" add -A
git -C "$t/main" commit -q -m change

# Stubs: each tool exits 1 when its name is in $FAIL (the step it stands for).
mkdir -p "$t/bin"
stub() { printf '#!/usr/bin/env bash\ncase " $FAIL " in *" %s "*) exit 1 ;; esac\nexit 0\n' "$2" > "$t/bin/$1"; chmod +x "$t/bin/$1"; }
cat > "$t/bin/npx" <<'S'
#!/usr/bin/env bash
case " $FAIL " in *" $2 "*) exit 1 ;; esac
exit 0
S
stub npm type-check
stub make lint
stub gh none
cat > "$t/bin/node" <<'S'
#!/usr/bin/env bash
case "$1 $2" in
  scripts/check-copy.mjs*) w=copy ;;
  'e2e/ci/select.mjs check') w=e2e-tags ;;
  *) w=i18n ;;
esac
case " $FAIL " in *" $w "*) exit 1 ;; esac
exit 0
S
chmod +x "$t/bin/npx" "$t/bin/node"
for gate in separators palette-drift page-anatomy; do
  printf '#!/usr/bin/env bash\ncase " $FAIL " in *" %s "*) exit 1 ;; esac\n' "$gate" > "$t/main/web/scripts/check-$gate.sh"
done

pass=0 failed=0
run() { # <expect ok|fail> <name> <FAIL words> [precheck.sh argument]
  local out got
  out=$(cd "$t/main" && FAIL="$3" BASE=origin/develop PATH="$t/bin:$PATH" bash scripts/precheck.sh ${4:-} 2>&1) && got=ok || got=fail
  if [ "$got" = ok ] && ! printf '%s' "$out" | grep -q 'precheck: ok'; then got="ok-without-message"; fi
  if [ "$got" = fail ] && printf '%s' "$out" | grep -q 'precheck: ok'; then got="fail-but-printed-ok"; fi
  if [ "$got" = "$1" ]; then echo "ok:   $2"; pass=$((pass + 1)); else echo "FAIL: $2 (want $1, got $got)"; failed=$((failed + 1)); fi
}
run ok   "every step passes" ""
run fail "prettier fails (first web step)" "prettier"
run fail "eslint fails (middle web step)" "eslint"
run fail "type-check fails" "type-check"
run fail "separators check fails" "separators"
run fail "palette check fails" "palette-drift"
run fail "page anatomy check fails" "page-anatomy"
run fail "copy check fails" "copy"
run fail "i18n sort check fails (last step)" "i18n"
run fail "a tree test fails" "vitest"
run fail "api lint fails" "lint"
run fail "two steps fail" "eslint copy"

# Remote mode (PRECHECK_REMOTE): the build host's result counts as is; when it
# cannot run the checks (status 3) every check runs here instead, and the
# local lock is taken. The stub stands for scripts/precheck-remote.sh.
printf '#!/usr/bin/env bash\nexit "$REMOTE_RC"\n' > "$t/main/scripts/precheck-remote.sh"
export PRECHECK_REMOTE=stub-host PRECHECK_LOCAL_LOCK="$t/local.lock"
REMOTE_RC=0 run ok   "remote: checks passed on the build host" "type-check"
REMOTE_RC=1 run fail "remote: checks failed on the build host" ""
REMOTE_RC=3 run fail "remote: build host unavailable, a failing check runs here" "type-check"
REMOTE_RC=3 run ok   "remote: build host unavailable, checks pass here" ""
[ -e "$t/local.lock" ] && echo "ok:   remote: the local fallback took the local lock" && pass=$((pass + 1)) ||
  { echo "FAIL: remote: the local fallback took no local lock"; failed=$((failed + 1)); }
REMOTE_RC=0 run fail "--checks (on the build host) runs the checks itself" "lint" --checks
unset PRECHECK_REMOTE PRECHECK_LOCAL_LOCK
printf 'package pkg\nfunc (\n' > "$t/main/server/new.go"
git -C "$t/main" commit -qam "unparsable"
run fail "gofmt cannot parse a file" ""

# A pushed branch that is behind its base but merges cleanly is checked as it
# is: the API lint must compare with the merge base, not the base's newer tip
# (otherwise lines the base changed since count as the branch's new code).
git -C "$t/main" push -q origin feature
mb=$(git -C "$t/main" rev-parse HEAD~2)
git -C "$t/main" checkout -q develop
printf 'package pkg\n\nvar later = 1\n' > "$t/main/server/later.go"
git -C "$t/main" add server/later.go && git -C "$t/main" commit -q -m "base moves on" && git -C "$t/main" push -q origin develop
git -C "$t/main" checkout -q feature
git -C "$t/main" revert --no-edit HEAD >/dev/null && git -C "$t/main" push -q origin feature
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$@" > "%s/make.args"\n' "$t" > "$t/bin/make"
run ok "behind but clean: checked as it is" ""
if grep -qx "BASE_REF=$mb" "$t/make.args"; then echo "ok:   api lint compares with the merge base"; pass=$((pass + 1));
else echo "FAIL: api lint compares with the merge base (got: $(tr '\n' ' ' < "$t/make.args"))"; failed=$((failed + 1)); fi

# A change with thousands of files: the checks of the first ones still run.
many="$t/main/web/public/a-directory-with-a-name-long-enough-to-fill-the-pipe"
mkdir -p "$many"
touch "$many"/file-{1..3000}.txt
git -C "$t/main" add -A
git -C "$t/main" commit -q -m "many files"
stub make lint
run fail "api lint fails in a change with thousands of files" "lint"

# The area tags of the browser tests are checked when a file under web/e2e changed.
run ok   "no change under web/e2e: the e2e tags are not checked" "e2e-tags"
mkdir -p "$t/main/web/e2e/specs"
printf "test('a', () => {})\n" > "$t/main/web/e2e/specs/01-a.spec.ts"
git -C "$t/main" add -A
git -C "$t/main" commit -q -m "a browser test"
run fail "e2e tag check fails" "e2e-tags"
run ok   "e2e tag check passes" ""

# web-tree-tests.sh finds a test that reads the tree by what it does, whatever
# its name and folder, and leaves the others to CI.
w="$t/web"
mkdir -p "$w/src/lib/__tests__" "$w/src/a (b)/[id]" "$w/src/test" "$w/console/src" "$w/scripts" "$w/node_modules/x"
echo "import { readdirSync } from 'node:fs'" | tee "$w/src/a (b)/[id]/lists.test.tsx" "$w/node_modules/x/dep.test.ts" > "$w/src/test/source-files.ts"
echo "await readdir('src')" > "$w/console/src/promises.test.ts"
echo "import.meta.glob('../**/*.tsx')" > "$w/src/vite-glob.test.ts"
echo "import fg from 'fast-glob'" > "$w/src/package-glob.test.ts"
echo "import { execFileSync } from 'node:child_process'" | tee "$w/src/command.test.ts" > "$w/scripts/count.mjs"
echo "import { sources } from '@/test/source-files'" > "$w/src/helper.test.ts"
echo "import { count } from '../scripts/count.mjs'" > "$w/src/script.test.ts"
echo "readFileSync('src/a.ts')" | tee "$w/src/lib/__tests__/gate.test.ts" > "$w/src/reads-one-file.test.ts"
echo "readFileSync('src/a.ts'); render(<A />)" > "$w/src/lib/__tests__/component.test.ts"
echo "expect(1)" | tee "$w/src/some-ratchet.test.ts" > "$w/src/plain.test.ts"
want="console/src/promises.test.ts
src/a (b)/[id]/lists.test.tsx
src/command.test.ts
src/helper.test.ts
src/lib/__tests__/gate.test.ts
src/package-glob.test.ts
src/script.test.ts
src/some-ratchet.test.ts
src/vite-glob.test.ts"
got=$(bash "$src/scripts/web-tree-tests.sh" "$w" | LC_ALL=C sort)
if [ "$got" = "$want" ]; then echo "ok:   tree tests are found by what they do"; pass=$((pass + 1));
else echo "FAIL: tree tests are found by what they do"; diff <(echo "$want") <(echo "$got") || true; failed=$((failed + 1)); fi

echo "$pass passed, $failed failed"
[ "$failed" = 0 ]
