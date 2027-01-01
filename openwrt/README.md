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
- `profiles/`: OpenWrt ImageBuilder device/package profiles (used by GitHub Actions).
- `configs/`: legacy full-buildroot OpenWrt `.config` files.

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

The `OpenWrt Snapshot` workflow builds `iptv-rs` directly from the current
repository (sharing the Rust build cache), stages `iptv-rs`, its UCI/init
files, and `luci-app-iptv` directly into ImageBuilder's `FILES=` overlay, and
assembles firmware with the official OpenWrt ImageBuilder without downloading
the OpenWrt SDK or compiling OpenWrt from source.

The default ImageBuilder profile is:

```text
openwrt/profiles/tenda-be12-pro.conf
```

Edit `PACKAGES` in the profile file to add packages (`pkg-name`) or remove
unwanted default packages (`-pkg-name`).

When running the workflow manually, set:

```text
openwrt_version = snapshot
profile_file = openwrt/profiles/tenda-be12-pro.conf
```

or target a fixed OpenWrt release version, for example:

```text
openwrt_version = 25.12.4
profile_file = openwrt/profiles/tenda-be12-pro.conf
```
