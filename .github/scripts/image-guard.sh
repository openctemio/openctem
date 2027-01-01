#!/usr/bin/env bash
# image-guard.sh <component> <image-ref>
#
# Release gates for a built image, run before it is pushed (docker-publish.yml)
# and on every image build of the merge queue (allinone-ci.yml):
#   1. size budget: the image's unpacked layers stay under the component's
#      budget below, so a stray `chown -R`, a second copy of a binary or a
#      build toolchain left in the runtime stage fails the build instead of
#      shipping;
#   2. non-root: the image config names a user that is not root;
#   3. no setuid/setgid file anywhere in the filesystem;
#   4. no HIGH/CRITICAL advisory with a fix in an OS package (trivy): a base
#      image refresh fixes those. A fix not yet published for the image's own
#      architecture only warns (image-guard-os.sh). Advisories in application dependencies are
#      listed as warnings; govulncheck and npm audit gate them in API/Web CI.
#   5. openctem-server only: every operator command of the server binary is in the
#      image, and a recovery kit it writes opens again (image-commands.sh).
# Needs docker and trivy on PATH.
# IMAGE_GUARD_REPORT=<file>: also append one JSON line per fixable HIGH/CRITICAL
# advisory (OS and application) to the file, for early-warning.sh, with
# fix_published (false: the fix is not yet published for the image's arch). The gates
# above are unchanged by it.
set -euo pipefail
comp="$1" img="$2"

# Unpacked size budgets in MB (the sum of the image's layers), about 15% above
# the size at the time the budget was set; raise one only with the reason in
# the commit message.
root_ok=""  # set with the reason for a component that must still run as root
case "$comp" in
  openctem-server)  budget=205 ;;  # 176 MB at v0.38.5 (131 MB when the budget was first set; the server binary grew with every module since)
  openctem-web)     budget=345 ;;  # 331 MB on next with the en+vi i18n catalogs (302 MB at v0.19.0; node alone is ~145 MB; the notices page added the notices data)
  openctem-console) budget=260 ;;  # node (~145 MB) + a 59 MB standalone build
  openctem)         budget=745     # 646 MB with the recovery kit (age) in the ops binary (561 MB at v0.18.0; the Go binaries grew with every module since); 15% headroom
                    root_ok="the supervisor starts as root only to run each process under its own uid without capabilities (deploy/allinone/supervise.sh)" ;;
  openctem-gateway) budget=75 ;;   # 63 MB (runs as uid 1000)
  migrations)       budget=36 ;;   # 31 MB at v0.38.5 (26 MB at v0.36.0): every release adds migration files, none is ever removed
  seed)             budget=25 ;;   # 17 MB
  *) echo "image-guard: no budget for component '$comp'; add one" >&2; exit 2 ;;
esac

fail=0
bad() { echo "::error::image-guard $comp: $*"; fail=1; }

bytes=$(docker history --human=false --format '{{.Size}}' "$img" | awk '{s+=$1} END{print s+0}')
mb=$(( (bytes + 1048575) / 1048576 ))
if [ "$mb" -gt "$budget" ]; then
  bad "unpacked size ${mb} MB exceeds the ${budget} MB budget"
else
  echo "image-guard $comp: size ${mb} MB (budget ${budget} MB)"
fi

user=$(docker image inspect --format '{{.Config.User}}' "$img")
case "${user%%:*}" in
  "" | 0 | root)
    if [ -n "$root_ok" ]; then
      echo "::warning::image-guard $comp: runs as root (allowed: $root_ok)"
    else
      bad "runs as root (USER '${user}'); set a non-root USER"
    fi ;;
  *) echo "image-guard $comp: user ${user}" ;;
esac

c=$(docker create "$img")
suid=$(docker export "$c" | tar -tvf - | awk '$1 ~ /^-..[sS]/ || $1 ~ /^-.....[sS]/ {print $NF}')
docker rm "$c" >/dev/null
if [ -n "$suid" ]; then
  bad "setuid/setgid files: $(echo "$suid" | tr '\n' ' ')"
else
  echo "image-guard $comp: no setuid/setgid files"
fi

if [ "$comp" = openctem-server ]; then
  bash "$(dirname "$0")/image-commands.sh" "$img" || fail=1
fi

# Fetch the vulnerability DB first, with retries: a registry hiccup (a 404 on a
# mirror layer) must fail as "DB unavailable", never be reported as advisories.
db_ok=0
for attempt in 1 2 3; do
  if trivy image --quiet --download-db-only; then db_ok=1; break; fi
  echo "image-guard $comp: vulnerability DB download failed (attempt $attempt), retrying"
  sleep $((attempt * 15))
done
if [ "$db_ok" != 1 ]; then
  echo "::error::image-guard $comp: could not download the vulnerability DB (registry outage), not an image problem"
  exit 1
fi

# OS packages: image-guard-os.sh fails only for fixes that exist for this
# image's architecture (it also writes the OS lines of IMAGE_GUARD_REPORT).
if ! bash "$(dirname "$0")/image-guard-os.sh" "$comp" "$img"; then
  fail=1
fi
if [ -n "${IMAGE_GUARD_REPORT:-}" ]; then
  trivy image --quiet --skip-db-update --scanners vuln --pkg-types library --ignore-unfixed --severity HIGH,CRITICAL --format json "$img" |
    jq -c --arg c "$comp" '.Results[]? | .Target as $t | .Vulnerabilities[]? | {component: $c, target: $t, pkg: .PkgName, installed: .InstalledVersion, fixed: .FixedVersion, id: .VulnerabilityID, severity: .Severity, kind: "library", fix_published: true}' \
    >>"$IMAGE_GUARD_REPORT" || true
fi
lib=$(trivy image --quiet --skip-db-update --scanners vuln --pkg-types library --ignore-unfixed \
  --severity HIGH,CRITICAL --format json "$img" |
  jq -r '[.Results[]? | .Target as $t | .Vulnerabilities[]? | "\($t): \(.PkgName) \(.InstalledVersion) -> \(.FixedVersion) \(.VulnerabilityID)"] | unique | .[]')
if [ -n "$lib" ]; then
  echo "::warning::image-guard $comp: application dependencies with fixable HIGH/CRITICAL advisories:"
  echo "$lib"
fi

[ "$fail" = 0 ] && echo "image-guard $comp: OK"
exit "$fail"
