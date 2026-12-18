#!/usr/bin/env bash
# Tests for image-guard-os.sh with fake docker, trivy and curl.
# Run: bash .github/scripts/image-guard-os.test.sh
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/image-guard-os.sh"
tmp="$(mktemp -d)"; trap 'find "$tmp" -delete' EXIT
pass=0 failed=0
mkdir -p "$tmp/bin" "$tmp/idx"
cat >"$tmp/bin/docker" <<'X'
#!/usr/bin/env bash
echo "$ARCH"
X
cat >"$tmp/bin/trivy" <<'X'
#!/usr/bin/env bash
cat "$TRIVY_JSON"
X
# curl: -o <file> <url>; serves $IDX/<repo>.tgz for .../<repo>/<arch>/APKINDEX.tar.gz, records the URL.
cat >"$tmp/bin/curl" <<'X'
#!/usr/bin/env bash
out="" url=""
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift ;; http*) url="$1" ;; esac; shift; done
echo "$url" >>"$LOG"
[ "${CURL_FAIL:-}" != 1 ] || exit 22
repo=$(echo "$url" | awk -F/ '{print $(NF-2)}')
cp "$IDX/$repo.tgz" "$out"
X
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH" IDX="$tmp/idx" LOG="$tmp/curl.log" IMAGE_GUARD_APK_MIRROR=https://mirror.invalid/alpine

mkindex() { # mkindex <repo> <pkg> <version>...  (pairs)
  local repo="$1"; shift; local d="$tmp/idx/d_$repo"; mkdir -p "$d"; : >"$d/APKINDEX"
  while [ $# -gt 0 ]; do printf 'C:Q1x\nP:%s\nV:%s\nA:x\n\n' "$1" "$2" >>"$d/APKINDEX"; shift 2; done
  tar -czf "$tmp/idx/$repo.tgz" -C "$d" APKINDEX
}
trivy_json() { # trivy_json <family> <osname> <pkg> <installed> <fixed>
  jq -n --arg f "$1" --arg n "$2" --arg p "$3" --arg i "$4" --arg x "$5" \
    '{Metadata:{OS:{Family:$f,Name:$n}},Results:[{Target:"img (\($f) \($n))",Vulnerabilities:[{PkgName:$p,InstalledVersion:$i,FixedVersion:$x,VulnerabilityID:"CVE-2026-124747",Severity:"HIGH"}]}]}'
}
check() { if [[ "$2" == 0 ]]; then echo "ok:   $1"; pass=$((pass + 1)); else echo "FAIL: $1"; failed=$((failed + 1)); fi; }
run() { : >"$tmp/report"; : >"$LOG"; IMAGE_GUARD_REPORT="$tmp/report" bash "$script" seed img >"$tmp/out" 2>&1 && rc=0 || rc=$?; }

export TRIVY_JSON="$tmp/trivy.json"
mkindex community zlib 1.0-r0

# 1. v0.33.0 arm64: index still serves the installed version -> warning, exit 0.
export ARCH=arm64
trivy_json alpine 3.25.1 busybox 1.38.0-r9 1.38.0-r12 >"$TRIVY_JSON"; mkindex main busybox 1.38.0-r9
run
check "unpublished arm64 fix exits 0" "$([[ $rc == 0 ]] && echo 0 || echo 1)"
check "warning names pkg, installed, fixed and arch" "$(grep -q '::warning::.*busybox 1.38.0-r9.*1.38.0-r12.*not yet published for aarch64' "$tmp/out" && echo 0 || echo 1)"
check "report has fix_published false" "$([[ "$(jq -r .fix_published "$tmp/report")" == false ]] && echo 0 || echo 1)"
check "index fetched for the arch and release" "$(grep -q 'alpine/v3.25/main/aarch64/APKINDEX.tar.gz' "$LOG" && echo 0 || echo 1)"

# 2. x86_64 serves the fix -> fails.
export ARCH=amd64; mkindex main busybox 1.38.0-r13
run
check "published x86_64 fix fails" "$([[ $rc == 1 ]] && echo 0 || echo 1)"
check "report has fix_published true" "$([[ "$(jq -r .fix_published "$tmp/report")" == true ]] && echo 0 || echo 1)"
check "x86_64 index used" "$(grep -q '/x86_64/' "$LOG" && echo 0 || echo 1)"

# 3. index cannot be fetched -> old behaviour (fail).
mkindex main busybox 1.38.0-r9; export ARCH=arm64
CURL_FAIL=1 run
check "unfetchable index still fails" "$([[ $rc == 1 ]] && echo 0 || echo 1)"

# 4. not Alpine -> old behaviour, no fetch.
trivy_json debian 12.5 libc6 2.36-1 2.36-2 >"$TRIVY_JSON"
run
check "non-Alpine fails" "$([[ $rc == 1 ]] && echo 0 || echo 1)"
check "non-Alpine fetches nothing" "$([[ ! -s "$LOG" ]] && echo 0 || echo 1)"

# 5. package missing from the index -> fails.
trivy_json alpine 3.25.1 curl 8.0-r0 8.0-r1 >"$TRIVY_JSON"
run
check "package absent from the index fails" "$([[ $rc == 1 ]] && echo 0 || echo 1)"

# 6. no vulnerabilities -> OK, nothing fetched.
echo '{"Metadata":{"OS":{"Family":"alpine","Name":"3.25.1"}},"Results":[{"Target":"x"}]}' >"$TRIVY_JSON"
run
check "clean image exits 0 without fetching" "$([[ $rc == 0 && ! -s "$LOG" ]] && echo 0 || echo 1)"

echo "$pass passed, $failed failed"; [[ $failed == 0 ]]
