#!/bin/sh
# Prepare the trimmed cloudflared tree and an alternate modfile.
#
# The engine embeds cloudflared's tunnel layer only. The pinned
# upstream module also carries the management CLI, Access/WARP
# client surfaces, tracing/Sentry/Prometheus telemetry, SOCKS and
# hello-world origins, and a gopacket dependency whose layer
# registry costs ~10MB of idle RSS. tools/cf-trim.patch removes
# everything that is not the Argo data/control plane (quick,
# fixed-token and config-file tunnels keep their registration,
# reconnect and ingress behaviour; removed features fail closed
# with an explicit error instead of silently degrading).
#
# This script materialises .build/cloudflared from the pinned
# module in the local module cache, applies the patch, and writes
# cf.mod/cf.sum (copies of go.mod/go.sum plus a replace directive)
# so builds and tests use the trimmed tree via -modfile=cf.mod.
# go.mod itself stays untouched. Idempotent: a stamp keyed by the
# patch hash and the pinned version skips re-preparation.
set -eu
cd "$(dirname "$0")/.."

GO=${GO:-go}
PATCH=tools/cf-trim.patch
DEST=.build/cloudflared
STAMP=.build/.cf-trim-stamp

CF_VERSION=$(awk '$1 == "github.com/cloudflare/cloudflared" {print $2}' go.mod)
[ -n "$CF_VERSION" ] || { echo "prepare_cf: cloudflared not in go.mod" >&2; exit 1; }
PATCH_HASH=$(python3 -c "import hashlib;print(hashlib.sha256(open('$PATCH','rb').read()).hexdigest())")
WANT="$CF_VERSION $PATCH_HASH"

if [ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$WANT" ] && [ -f cf.mod ]; then
  echo "prepare_cf: trimmed cloudflared up to date ($CF_VERSION)"
  exit 0
fi

echo "prepare_cf: materialising trimmed cloudflared $CF_VERSION"
"$GO" mod download github.com/cloudflare/cloudflared
MODCACHE=$("$GO" env GOMODCACHE)
SRC="$MODCACHE/github.com/cloudflare/cloudflared@$CF_VERSION"
[ -d "$SRC" ] || { echo "prepare_cf: module dir missing: $SRC" >&2; exit 1; }

rm -rf "$DEST"
mkdir -p .build
cp -a "$SRC" "$DEST"
chmod -R u+w "$DEST"
# Apply with patch(1): git apply inside a subdirectory of a
# checkout silently applies relative to the repo root (or not
# at all), which CI caught. Verify a sentinel file afterwards.
(cd "$DEST" && patch -p1 --no-backup-if-mismatch -s < "../../$PATCH")
[ -f "$DEST/cfmetrics/cfmetrics.go" ] || {
  echo "prepare_cf: patch did not apply (cfmetrics sentinel missing)" >&2
  exit 1
}

cp go.mod cf.mod
cp go.sum cf.sum
printf '\nreplace github.com/cloudflare/cloudflared => ./.build/cloudflared\n' >> cf.mod
mkdir -p .build
printf '%s' "$WANT" > "$STAMP"
echo "prepare_cf: done (use -modfile=cf.mod)"
