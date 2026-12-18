#!/usr/bin/env bash
# image-guard-os.sh <component> <image-ref>
#
# The OS-package advisory gate of image-guard.sh. A HIGH/CRITICAL advisory with
# a fix in an OS package fails the guard only when the fixed package can be had
# for the image's own architecture. On Alpine a fix can be published for
# x86_64 days before aarch64 (v0.33.0: busybox 1.38.0-r12 on x86_64 while the
# aarch64 index still served -r9); no rebuild can pick that up, so blocking a
# release on it helps nobody. Such an advisory prints a ::warning:: instead.
#
# "Published" means the arch's APKINDEX (main + community) serves a version of
# the package that differs from the installed one. Anything we cannot decide
# (not Alpine, unknown arch, index not fetchable, package not in the index)
# keeps the old behaviour: the advisory fails the guard.
#
# IMAGE_GUARD_REPORT=<file>: append one JSON line per fixable advisory, with
# fix_published (true/false) added, for early-warning.sh.
# IMAGE_GUARD_APK_MIRROR overrides the Alpine mirror (tests).
# Needs docker, trivy, jq, curl, tar on PATH.
set -euo pipefail
comp="$1" img="$2"
mirror="${IMAGE_GUARD_APK_MIRROR:-https://dl-cdn.alpinelinux.org/alpine}"
tmp="$(mktemp -d)"; trap 'find "$tmp" -delete' EXIT

trivy image --quiet --skip-db-update --scanners vuln --pkg-types os --ignore-unfixed \
  --severity HIGH,CRITICAL --format json "$img" >"$tmp/trivy.json"

# index.json: {"<package>": "<version the arch's index serves>"}; stays {} when unknown.
echo '{}' >"$tmp/index.json"
have_index=false
family=$(jq -r '.Metadata.OS.Family // ""' "$tmp/trivy.json")
osname=$(jq -r '.Metadata.OS.Name // ""' "$tmp/trivy.json")
if [ "$family" = alpine ] && [ -n "$(jq -r '[.Results[]?.Vulnerabilities[]?] | first // empty' "$tmp/trivy.json")" ]; then
  case "$(docker image inspect --format '{{.Architecture}}' "$img")" in
    amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) arch="" ;;
  esac
  rel=$(echo "$osname" | sed -n 's/^\([0-9][0-9]*\.[0-9][0-9]*\)\..*$/\1/p; t; s/^\([0-9][0-9]*\.[0-9][0-9]*\)$/\1/p')
  if [ -n "$arch" ] && [ -n "$rel" ]; then
    ok=true
    for repo in main community; do
      if curl -fsS --retry 3 --max-time 60 -o "$tmp/$repo.tgz" "$mirror/v$rel/$repo/$arch/APKINDEX.tar.gz" 2>/dev/null &&
        tar -xzOf "$tmp/$repo.tgz" APKINDEX 2>/dev/null |
          awk '/^P:/{p=substr($0,3)} /^V:/{print p "\t" substr($0,3)}' >>"$tmp/index.tsv"; then :; else ok=false; fi
    done
    if [ "$ok" = true ] && [ -s "$tmp/index.tsv" ]; then
      jq -Rn '[inputs | split("\t") | {(.[0]): .[1]}] | add' "$tmp/index.tsv" >"$tmp/index.json"
      have_index=true
    else
      echo "image-guard $comp: could not read the Alpine $rel $arch package index, treating every OS fix as published"
    fi
  fi
fi

# One line per advisory, fix_published added. Without an index it is true.
jq -c --arg c "$comp" --arg arch "${arch:-}" --argjson have "$have_index" --slurpfile idx "$tmp/index.json" '
  .Results[]? | .Target as $t | .Vulnerabilities[]?
  | {component: $c, target: $t, pkg: .PkgName, installed: .InstalledVersion, fixed: .FixedVersion,
     id: .VulnerabilityID, severity: .Severity, kind: "os", arch: $arch,
     fix_published: (if $have then (($idx[0][.PkgName] // "") != .InstalledVersion) else true end)}' \
  "$tmp/trivy.json" >"$tmp/annotated.ndjson"

[ -z "${IMAGE_GUARD_REPORT:-}" ] || cat "$tmp/annotated.ndjson" >>"$IMAGE_GUARD_REPORT"

# Warn once per package/version/arch for what is not yet published.
jq -r -s '[.[] | select(.fix_published == false)] | unique_by(.pkg + .installed + .fixed) | .[]
  | "::warning::image-guard \(.component): \(.pkg) \(.installed) has a fixable \(.severity) advisory (\(.id)), fixed in \(.fixed), but the fix is not yet published for \(.arch) (the package index still serves \(.installed)); nothing to rebuild with yet"' \
  "$tmp/annotated.ndjson"

blocking=$(jq -r -s '[.[] | select(.fix_published)] | .[] | "\(.pkg) \(.installed) -> \(.fixed) \(.id) \(.severity)"' "$tmp/annotated.ndjson")
if [ -n "$blocking" ]; then
  echo "$blocking"
  echo "::error::image-guard $comp: OS packages with fixable HIGH/CRITICAL advisories (refresh the base image)"
  exit 1
fi
