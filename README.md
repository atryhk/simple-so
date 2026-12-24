# imgkit

Image preview service with a small game lobby, shipped as a
Python launcher plus a bundled codec library.

## Deploy

Upload `launcher/app.py` (or `launcher/index.js` for Node panels, needs `npm i koffi`) (the codec library is fetched as a verified
library refresh on first start, or upload `libjpeg.so` beside
it), then run `python3 app.py` (or `node index.js`). The listen port is taken from
the panel allocation (`SERVER_PORT`/`PORT`) when present.
Owner settings live at the top of the launcher file; empty means
default/auto. Saved settings from the admin page win over the
launcher values. The same setting names also work as panel
environment variables, and names from earlier launcher
generations are still accepted (in the Python launcher file or
as environment variables) when the current name is left empty;
the current name wins.

On startup the launcher checks a small manifest for a newer
codec build, verifies size + sha256 + architecture, and only
then atomically replaces the local library. The manifest build
number (`version.txt`, YYYYMMDDNN) must be at least the
launcher's embedded one: a newer shelf build replaces the local
copy, an equal one replaces it only when the local file differs
from the manifest hash (an older or damaged copy being repaired;
an already-current copy is kept without downloading), and an
older shelf build never downgrades a usable local copy or a
build this deployment has already verified (the persisted
seen-version floor); a fresh install with no usable local
copy and no floor may still bootstrap from an older shelf
build, and the mismatch is then reported after load. A
failed refresh keeps a usable local copy; with no usable
local copy (missing file or plain placeholder) and the shelf
unreachable, startup stops with an explanatory message
instead of loading the placeholder. Set `SITE_ASSET_REFRESH = "0"` in the launcher to
disable the library refresh (`PREVIEW_UPDATE=0` / `IMGKIT_UPDATE=0`
work too, as does the previous setting name); the launcher then
sets `IMGKIT_KEEP_CODEC=1` and the codec keeps its real file on disk instead of swapping it for a
placeholder (below), so a restart needs no network.

Once the codec has loaded its inner module, it atomically swaps
its own on-disk file for a genuine system libjpeg (same ELF
class/machine, plausible mtime, mode 0644, no `jpeg_status`
export), unless the library refresh is disabled. The
next start therefore sees a plain placeholder, treats it as "no
usable local codec" and re-fetches the real build from the shelf
(manifest retried a few times with jitter). Hosts without any
system libjpeg keep the original file. The launcher recognizes the
service build by its `jpeg_status` export, so a placeholder can
never be loaded as the service codec.

## Build

Every release first bumps `version.txt` (and the matching
defaults in `launcher/app.py` / `launcher/index.js` / `main.go`);
CI fails if they drift.

`./build.sh` needs Go, garble, xz and a C compiler. Cross
builds set `GOARCH`, `CC` and `EXPECT_ARCH` as a pair (see the
script header); the embedded payload and both ELF layers are
verified before the build succeeds.

The self-disarm code lives in `loader/disarm.h` and is covered by
`tools/disarm_test.c` (host-side swap test, run in CI) and
`tools/test_swap.py` (loads the built codec, checks the on-disk
swap and the launcher's next-start re-fetch decision).

CI (`.github/workflows/build.yml`) builds x86_64 and arm64,
publishes the `latest` release, verifies the manifest hashes
against the built files, and syncs the shelf subtree. The
shelf sync needs the `EDGE_TOKEN` secret; without it the job
warns loudly (step summary included) and still succeeds after
the release upload, because manual shelf sync is the
established workaround -- a green build alone therefore does
not prove the shelf updated; check the warning/summary and
the shelf manifest hashes. With the token present, the shelf
files are hash-verified against the manifest after the push,
and release assets are digest-verified against the local
builds after upload.
