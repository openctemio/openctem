# Install OpenCTEM v1.2.3 with Docker Compose. The host needs Docker only.
# This downloads the signed Compose bundle, checks the signature of the
# release checksums (cosign runs in the container the installer pins by
# digest) and the bundle's checksum, then starts the installer. Nothing runs
# before both checks pass.
v=v1.2.3 u=https://github.com/openctemio/openctem/releases/download/$v
curl -fsSLO "$u/openctem-compose-$v.tar.gz" -fsSLO "$u/checksums-sha256.txt" -fsSLO "$u/checksums-sha256.txt.sigstore.json" &&
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  --user "$(id -u):$(id -g)" --tmpfs /tmp:size=64m -e HOME=/tmp -v "$PWD:/work:ro" -w /work \
  ghcr.io/sigstore/cosign/cosign:v3.1.3@sha256:9e5c2f2edc34351160407ca3416c61855bdf9403c3c5936e0f0be7fc261611b8 \
  verify-blob checksums-sha256.txt --bundle checksums-sha256.txt.sigstore.json \
  --certificate-identity "https://github.com/openctemio/openctem/.github/workflows/release.yml@refs/tags/$v" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com &&
sha256sum --ignore-missing -c checksums-sha256.txt &&
tar -xzf "openctem-compose-$v.tar.gz" && cd "openctem-compose-$v" && ./install.sh
