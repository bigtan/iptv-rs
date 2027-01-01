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
   - Builds OpenWrt `main` (snapshot) directly from the GitHub source repository
     using `openwrt/configs/mediatek-filogic-snapshot.config`, avoiding slow
     upstream snapshot tarball downloads.
   - Compiles `iptv-rs` locally (sharing the Rust build cache) and injects it
     via `IPTV_LOCAL_BIN`.
   - Uses 3-tier OpenWrt caching (`staging_dir/host*` + `toolchain-*`, `dl/`,
     and `ccache`) to accelerate rebuilds.
   - Triggers on `v*` tag pushes and manual `workflow_dispatch`.

2. **`OpenWrt Release`** (`.github/workflows/openwrt-release.yml`):
   - Builds firmware for official OpenWrt releases (e.g. `25.12.7`) using
     official pre-baked `ghcr.io/openwrt/sdk` and `ghcr.io/openwrt/imagebuilder`
     containers over GitHub's internal network.
   - Uses concise ImageBuilder profile files under `openwrt/profiles/` (edit
     `PACKAGES` to add `pkg-name` or remove `-pkg-name`).
   - Trigger manually via `workflow_dispatch` with `openwrt_version` and
     `profile_file`.
