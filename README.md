# OpenDNS

**English** | [简体中文](./README_ZH.md)

A high hit-rate home DNS server written in Rust (Phase 1) with `dnsmasq`-style configuration, **RFC 8767 optimistic caching (Serve-Stale)**, proactive hot-domain prefetching, disk persistence, multi-upstream **UDP / TCP / DoT / DoH** routing with **GeoSite**, and a modern flat React WebUI embedded in a single binary.

## Key Features

- **4-Layer Optimistic Caching Architecture**:
  - **Fresh hits** respond in microseconds with real-time TTL countdown;
  - **Serve-Stale (RFC 8767)**: expired records continue to be served immediately within `serve-stale-ttl` (default 3 days) using a short answer TTL (`serve-stale-answer-ttl=30`), while refreshing asynchronously in the background via Single-Flight deduplication;
  - **Proactive Prefetching**: hot domains (`hit_count >= prefetch-min-hits`) refresh silently before expiry while preserving hit counts across updates;
  - **Atomic Snapshot Persistence**: saves warm cache entries to JSON periodically and on graceful shutdown so restarts keep hot records.
- **Multi-Upstream & GeoSite Split Routing**:
  - Supports `udp://` (with automatic `TC=1` → TCP fallback), `tcp://`, `tls://` (DoT), and `https://` (DoH over HTTP/2);
  - Supports `fastest` (EWMA latency-based selection), `round-robin`, and `fallback` strategies with failover and active latency probing;
  - Pure-Rust V2Ray `geosite.dat` protobuf decoder (loads only referenced categories on demand for low memory usage) plus plain-text GeoSite rule files (`domain:`, `full:`, `keyword:`, `regexp:`);
  - Compatible with system `hosts`, `addn-hosts`, `host-record`, `address=` overrides, plain/hosts blocklists, and AdGuard `||domain^` / `@@||allow^` syntax.
- **dnsmasq-Style Config & Hot Reload**:
  - Supports `conf-file` and `conf-dir` includes, line-numbered syntax validation, live save & reload from the WebUI, and Unix `SIGHUP` reload.
  - See [opendns.example.conf](./opendns.example.conf) for a complete annotated template.
- **Single-Binary Embedded React WebUI**:
  - Modern flat design with **English / 简体中文** language switching and **Light / Dark** theme toggle (persisted in `localStorage`);
  - **Overview Dashboard**: unified timeframe selector (`15m` / `30m` / `1h` / `6h` / `24h` / `All`) driving KPI cards, **P50 / P90 / P99** latency percentiles, stacked query trend chart with floating zero-jitter tooltip, and a **10×10 waffle return-type chart** (`Cache Hit`, `Upstream`, `Local Record`, `Blocked`, `Timeout`, `Error`);
  - **Query Logs**: live filtering by domain/IP/answer, record type, and status (including `Cache Hit` and `Timeout`);
  - **Cache Inspector**: browse Fresh/Stale/Negative entries, refresh or delete individual keys, prune, flush, or persist on demand;
  - **Upstreams & Rules**: health/EWMA dashboard, one-click upstream latency probe, GeoSite & local rule summary, and interactive **Route & DNS Tester**;
  - **Configuration Editor**: online validation, save & hot reload, and directive quick reference;
  - **DHCP (Phase 2 preview)**: displays parsed `dhcp-*` directives reserved for Phase 2.

## Quick Start

### Build from Source

```bash
# 1. Build the React WebUI
cd web && npm install && npm run build && cd ..

# 2. Build the single release binary (embeds web/dist/)
cargo build --release

# 3. Copy the example config and run
cp opendns.example.conf opendns.conf
./target/release/opendns -c opendns.conf
```

Open `http://127.0.0.1:8080` for the WebUI console. The DNS listening port is configured via `port=` (default `5353` in the example config; change to `53` for production router/LAN use).

### Run with Docker

```bash
docker build -t opendns .
docker run -d --name opendns \
  -p 53:53/udp -p 53:53/tcp -p 8080:8080 \
  -v $(pwd)/opendns.conf:/etc/opendns/opendns.conf \
  -v $(pwd)/data:/etc/opendns/data \
  opendns
```

See [Dockerfile](./Dockerfile) for multi-stage build details.

### CLI Options

| Flag | Description |
| --- | --- |
| `-c, --config <PATH>` | Path to `dnsmasq`-style configuration file (default: `opendns.conf`) |
| `--port <PORT>` | Override the DNS listening port |
| `--webui-listen <ADDR>` | Override the WebUI listening address (e.g. `0.0.0.0:8080`) |
| `--check-config` | Validate the configuration file and exit |

## Roadmap

- **Phase 1 (Current)**: DNS server, 4-layer optimistic caching, proactive prefetching, snapshot persistence, UDP/TCP/DoT/DoH upstreams, GeoSite split routing, blocklists, and embedded bilingual React WebUI
- **Phase 2 (Planned)**: DHCPv4 server (address pool allocation, static MAC bindings, lease persistence, automatic local DNS & PTR registration)

## License

MIT — see [LICENSE](./LICENSE).
