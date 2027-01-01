OpenWrt packaging plan for IPTV
===============================

This directory contains feed-style package definitions for OpenWrt 25.12+.

Design goals
------------

- Keep the OpenWrt integration UCI-native: LuCI edits `/etc/config/iptv`.
- Keep the Rust daemon portable: the init script renders UCI into the existing
  TOML format at `/var/etc/iptv.toml` (with `0600` owner-only permissions)
  before starting or reloading the service.
- Use `procd` for lifecycle, logging, respawn, and UCI reload triggers, sending
  hitless `SIGHUP` reloads when listener settings (`bind`, `bind_interface`,
  `workers`) are unchanged and restarting automatically when they change.
- Support restricting the HTTP listener to a LAN interface (such as `br-lan`)
  via `bind_interface` (`SO_BINDTODEVICE`) so `[::]:7088` is not exposed on
  WAN or `pppoe-iptv` interfaces, as well as standalone UDP/RTSP proxy-only
  mode without upstream account credentials.
- Keep the web UI as a modern LuCI JavaScript app with `menu.d` and `rpcd`
  ACL declarations.
- Install prebuilt musl release binaries so SDK builds do not need to build
  Rust, rustc, or LLVM.

Package layout
--------------

- `iptv/`: daemon binary package, default UCI config, and procd init script.
- `luci-app-iptv/`: LuCI UI package depending on the daemon package.
- `configs/`: full-buildroot OpenWrt `.config` files (used by `OpenWrt Snapshot`).
- `profiles/`: OpenWrt ImageBuilder device/package profiles (used by `OpenWrt Release`).

Expected feed usage
-------------------

From an OpenWrt source tree or SDK, copy the package directories into the local
package tree:

```sh
cd openwrt

mkdir -p package/iptv
cp -a ~/iptv-rs/openwrt/iptv package/iptv/
cp -a ~/iptv-rs/openwrt/luci-app-iptv package/iptv/
```

Update feeds, select packages, then compile:

```sh
./scripts/feeds update -a
./scripts/feeds install iptv luci-app-iptv
make menuconfig
make package/iptv/compile package/luci-app-iptv/compile
```

By default, `iptv/Makefile` downloads immutable prebuilt musl release assets
from GitHub Releases (`aarch64` and `x86_64`). To package a locally compiled
binary instead (skipping the release download), pass `IPTV_LOCAL_BIN`:

```sh
make package/iptv/compile package/luci-app-iptv/compile \
  IPTV_LOCAL_BIN=/path/to/iptv-rs \
  IPTV_LOCAL_LICENSE=/path/to/LICENSE
```

GitHub Actions firmware builds
------------------------------

Two workflows are provided:

1. **`OpenWrt Snapshot`** (`.github/workflows/openwrt-snapshot.yml`):
   - Builds OpenWrt `main` (snapshot) directly from `github.com/openwrt/openwrt`
     with all feeds rewritten from `git.openwrt.org` to `github.com/openwrt/*`
     using `openwrt/configs/mediatek-filogic-snapshot.config`, avoiding slow
     upstream snapshot tarball downloads.
   - Compiles `iptv-rs` locally (sharing the exact `Swatinem/rust-cache@v2`
     cache with `build.yml` and `release.yml`) and injects it via
     `IPTV_LOCAL_BIN`.
   - Uses 3-tier, zero-waste OpenWrt caching:
     - `staging_dir/host` + `staging_dir/toolchain-*` keyed on the exact
       `tools/` + `toolchain/` tree hashes, build-relevant `.mk` files, and
       toolchain-related `.config` flags, with uniform nanosecond `touch -r`
       stamp refresh on exact cache hits (`make prepare` on cache misses).
     - `dl/` restored via `actions/cache/restore@v5` and saved via
       `actions/cache/save@v5` under a content-addressed key only when changed.
     - `.ccache` restored via `actions/cache/restore@v5` and saved only when
       new cache objects are generated (`>= 10` files).
   - Triggers on `v*` tag pushes and manual `workflow_dispatch`.

2. **`OpenWrt Release`** (`.github/workflows/openwrt-release.yml`):
   - Builds firmware for official OpenWrt releases (e.g. `25.12.7`) using
     official pre-baked `ghcr.io/openwrt/sdk` and `ghcr.io/openwrt/imagebuilder`
     containers over GitHub's internal network, pulled in parallel with
     `iptv-rs` compilation (sharing the same `Swatinem/rust-cache@v2` cache).
   - Rewrites SDK `luci` feed URLs to `github.com/openwrt/*`, caches
     ImageBuilder's `/builder/dl` package cache conditionally via
     `actions/cache/restore@v5` + `save@v5`, and prefers a fast US mirror
     (`mirror.math.princeton.edu`) with `downloads.cdn.openwrt.org` fallback.
   - Uses concise ImageBuilder profile files under `openwrt/profiles/` (edit
     `PACKAGES` to add `pkg-name` or remove `-pkg-name`):
     - `openwrt/profiles/glinet-gl-mt6000.conf` (default, supported in `25.12.7`).
     - `openwrt/profiles/tenda-be12-pro.conf` (for once `tenda_be12-pro` enters a stable release).
   - Trigger manually via `workflow_dispatch` with `openwrt_version` and
     `profile_file`.
