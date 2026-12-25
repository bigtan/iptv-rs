# iptv-rs

English | [简体中文](README.md)

`iptv-rs` is an independently maintained IPTV proxy written in Rust.

It provides:
- playlist and XMLTV generation
- UDP multicast proxying with shared hub fan-out and fast channel join
- Telecom FCC bootstrap for `/udp/...?...` streams
- RTSP replay/live proxying with a native Rust RTSP client
- alias/group/resolution rules
- lightweight management endpoints and hitless `SIGHUP` hot reload

## License

- This project is licensed under `AGPL-3.0-only`. See [LICENSE](LICENSE).
- Third-party attribution is documented in [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- Retained third-party license texts are stored in [licenses/](licenses).

## Usage

```text
Usage: iptv-rs [OPTIONS]

Options:
  -u, --user <USER>                        Login username (or config [app].user; optional in proxy-only mode)
  -p, --passwd <PASSWD>                    Login password (or config [app].passwd; optional in proxy-only mode)
  -m, --mac <MAC>                          MAC address (or config [app].mac; optional in proxy-only mode)
  -i, --imei <IMEI>                        IMEI (or config [app].imei) [default: ]
      --eds-url <EDS_URL>                  Upstream EDS authentication URL (or config [app].eds_url)
  -b, --bind <BIND>                        Bind address:port (or config [app].bind) [default: 0.0.0.0:7878]
      --bind-interface <BIND_INTERFACE>    Bind HTTP listener to interface via SO_BINDTODEVICE (or config [app].bind_interface)
      --workers <WORKERS>                  HTTP worker thread count (or config [app].workers)
      --max-streams <MAX_STREAMS>          Max concurrent active proxy streams (or config [app].max_streams) [default: 64]
  -a, --address <ADDRESS>                  IP address/interface name (or config [app].address) [default: ]
  -I, --interface <INTERFACE>              Interface to request (or config [app].interface)
  -c, --config <CONFIG>                    Config file path (TOML)
      --udp-proxy                          Use UDP proxy
      --rtsp-proxy                         Use rtsp proxy
  -h, --help                               Print help
```

When `--udp-proxy` or `--rtsp-proxy` is enabled, `--user`, `--passwd`, and `--mac` are optional so `iptv-rs` can run in standalone proxy-only mode without upstream EPG credentials.

## Configuration

Most runtime options can be placed into a TOML config file and loaded with `-c`.

Example file:
- [config/iptv.toml](config/iptv.toml)

Key sections:
- `[app]`: login (optional in proxy-only mode), upstream EDS discovery URL (`eds_url`, defaults to Guangdong Telecom EDS), bind address (`bind`), HTTP listener interface (`bind_interface`, recommended `"br-lan"` on Linux/OpenWrt via `SO_BINDTODEVICE` so `[::]:7088` is not exposed on `pppoe-iptv` or WAN IPv6), HTTP worker count (`workers`, e.g. `2` on routers), max concurrent proxy streams (`max_streams`, defaults to `64`), and proxy switches
- `[auth]`: token protection, defaulting to protecting `playlist`, `xmltv`, `manage`, `rtsp`, `udp`, and `logo` when `auth.token` is set
- `[fcc]`: FCC enablement and timeout tuning
  Uses RTP sequence numbers for multicast switchover: switches immediately on seamless unicast/multicast sequence overlap, while gating `FCC_TERM` signaling and the `deadline` fallback on `switch_min_unicast_ms` (default `500` ms).
- `[alias]`: alias rewrite rules
- `[resolution]`: quality scoring rules
- `[groups]`: channel grouping
- `[sorting]`: same-alias resolution sorting rules
- `[template]`: playlist rendering templates
- `[xmltv]`: XMLTV naming behavior
- `[manage]`: management endpoint enablement

Hot reload: on Unix/Linux, sending `SIGHUP` (or calling `POST /manage/reload`) reloads the configuration file and clears caches hitlessly without dropping active UDP/RTSP streams (changing listener parameters `bind`, `bind_interface`, or `workers` requires a full process restart).

## Endpoints

- `/playlist`
- `/xmltv`
- `/status`
- `/manage`
- `/manage/config`
- `/manage/reload`
- `/manage/test?name=...`
- `/manage/channels`
- `/manage/channels/html`
- `/udp/{addr}?fcc=ip:port`
- `/rtp/{addr}?fcc=ip:port`
- `/rtsp/{tail:.*}`

## Authentication

If `auth.token` is configured and an endpoint is protected, you can pass the token by:

- `Authorization: Bearer <TOKEN>`
- `X-Api-Token: <TOKEN>`
- `?token=<TOKEN>`

When `rtsp`, `udp`, or `logo` is protected, generated playlist URLs carry the
configured token automatically. The local token is removed before an RTSP
request is forwarded upstream.

The `/rtsp` and `/udp` routes are available only when their corresponding
proxy switch is enabled. These proxy endpoints are intended for trusted LANs;
protect them with an authentication token if they are exposed more broadly.

Successful upstream authorization is refreshed every six hours. Before opening
a stream, the service also refreshes authorization when the last success is
older than eight hours. An RTSP 401/403 response triggers one forced refresh and
one transparent setup retry.

Management pages embed their stylesheet and do not require Internet access.

## Build

Native build:

```bash
cargo build --release
```

Release builds optimize the media forwarding hot path for throughput. If binary
size matters more than CPU usage, use `cargo build --profile release-small`.

Cross build (pure Rust, using the official toolchain + `rust-lld`):

```bash
rustup target add aarch64-unknown-linux-musl
RUSTFLAGS="-C linker-flavor=ld.lld -C linker=$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | awk '/^host:/{print $2}')/bin/rust-lld" \
  cargo build --release --target aarch64-unknown-linux-musl
```

## OpenWrt Integration

This repository provides native OpenWrt package definitions under [openwrt/](openwrt):

- `iptv`: Daemon package containing prebuilt musl release binaries, a procd init script, and default UCI configuration.
- `luci-app-iptv`: Modern LuCI Web UI application for graphical configuration.

### Service Management and UCI Configuration

Service lifecycle is managed by OpenWrt's `procd`. Configuration is stored in `/etc/config/iptv`. When starting or reloading, the init script renders UCI settings into `/var/etc/iptv.toml` with owner-only (`0600`) permissions. When `bind`, `bind_interface`, and `workers` are unchanged, `/etc/init.d/iptv reload` (including LuCI Save & Apply) sends `SIGHUP` for hitless hot reload without dropping active streams.

Common service commands:

```sh
# Enable at startup and start the service
/etc/init.d/iptv enable
/etc/init.d/iptv start

# Check status or hitlessly reload configuration
/etc/init.d/iptv status
/etc/init.d/iptv reload
```

Example configuration via UCI CLI (setting `bind_interface='br-lan'` is recommended on standard OpenWrt routers to restrict HTTP listening to LAN):

```sh
uci set iptv.main.enabled='1'
uci set iptv.main.bind_interface='br-lan'
uci set iptv.main.user='YOUR_USER'
uci set iptv.main.passwd='YOUR_PASSWORD'
uci set iptv.main.mac='YOUR_MAC'
uci set iptv.main.interface='pppoe-iptv'
uci commit iptv
/etc/init.d/iptv restart
```

### Building and Feed Integration

Package directories can be copied into an OpenWrt source tree or SDK for compilation, or built via GitHub Actions workflows. See [openwrt/README.md](openwrt/README.md) for full build instructions and feed details.
