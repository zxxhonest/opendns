<p align="center">
  <img src="./assets/logo.svg" alt="OpenDNS Logo" width="72" height="72" />
</p>

<h1 align="center">OpenDNS</h1>

<p align="center">
  <a href="./README.md">English</a> | <strong>简体中文</strong>
</p>

使用 Rust 编写的高命中率家庭 DNS 服务器（Phase 1），兼容 `dnsmasq` 风格配置文件，内置 **RFC 8767 乐观缓存（Serve-Stale）**、热点域名主动预取与磁盘持久化，支持多上游 **UDP / TCP / DoT / DoH** 与 **GeoSite 分流**，并将现代扁平风格 React WebUI 单二进制内嵌发布。

## 核心特性

- **4 层乐观缓存架构**：
  - **Fresh 命中**：TTL 未过期时微秒级返回并实时递减剩余 TTL；
  - **Serve-Stale（RFC 8767）**：记录过期后在 `serve-stale-ttl`（默认 3 天）窗口内立即以短 TTL（`serve-stale-answer-ttl=30`）响应，并在后台通过 Single-Flight 去重异步刷新上游；
  - **热点主动预取**：热点域名（`hit_count >= prefetch-min-hits`）在到期前自动后台静默刷新，刷新期间保留命中计数；
  - **原子快照持久化**：定时及优雅退出时将缓存写入 JSON 快照，重启服务不丢失热点记录。
- **多上游与 GeoSite 分流**：
  - 支持 `udp://`（遇 `TC=1` 自动回退 TCP）、`tcp://`、`tls://`（DoT）、`https://`（DoH HTTP/2）；
  - 支持 `fastest`（EWMA 延迟自动优选）、`round-robin`、`fallback` 策略与故障转移、主动延迟探测；
  - 纯 Rust 解析 V2Ray `geosite.dat`（按需仅加载配置引用的分类以节省内存），同时支持纯文本 GeoSite 规则文件（`domain:` / `full:` / `keyword:` / `regexp:`）；
  - 兼容系统 `hosts`、`addn-hosts`、`host-record`、`address=`、hosts/纯域名拦截列表以及 AdGuard `||domain^` / `@@||allow^` 语法。
- **dnsmasq 风格配置与热重载**：
  - 支持 `conf-file` / `conf-dir` 引入、带行号语法校验、WebUI 在线保存并热重载以及 Unix `SIGHUP` 热重载。
  - 完整示例配置见 [opendns.example.conf](./opendns.example.conf)。
- **单二进制内嵌 React WebUI**：
  - 现代扁平设计，支持 **简体中文 / English** 一键切换与 **亮/暗主题**（持久化至 `localStorage`）；
  - **运行概览**：统一分时段选择器（`15分钟` / `30分钟` / `1小时` / `6小时` / `24小时` / `全部`）联动顶部 KPI 卡片、**P50 / P90 / P99** 延迟分位、带零抖动悬浮提示的堆叠趋势柱图，以及 **10×10 方格返回类型分布图**（`缓存命中`、`上游返回`、`本地记录`、`规则拦截`、`上游超时`、`查询错误`）；
  - **查询日志**：按域名/IP/应答、记录类型及状态（含 `缓存命中`、`超时`）实时筛选；
  - **乐观缓存管理**：查看 Fresh/Stale/负缓存条目，支持单条刷新/删除、清理过期、清空与立即持久化；
  - **上游与分流**：上游健康与 EWMA 延迟面板、一键探测、GeoSite 与本地规则统计、交互式 **路由与解析测试器**；
  - **配置管理**：在线校验、保存热重载及常用指令速查；
  - **DHCPv4 / DHCPv6 与 IPv6 RA（SLAAC）**：查看 IPv4 地址池、IPv6 前缀与 `M/O/A/L` 标志（RDNSS / DNSSL）、活动租约回收、静态绑定、自动 DNS 域名，并支持手动触发 RA 通告。

## 快速开始

### 从源码编译

```bash
# 1. 构建前端资源
cd web && npm install && npm run build && cd ..

# 2. 编译单二进制（自动内嵌 web/dist/）
cargo build --release

# 3. 准备配置并启动
cp opendns.example.conf opendns.conf
./target/release/opendns -c opendns.conf
```

启动后访问 `http://127.0.0.1:8080` 打开控制台。DNS 监听端口通过 `port=` 配置（示例为 `5353`，正式部署可改为 `53`）。

### 使用 Docker 部署

```bash
docker build -t opendns .
docker run -d --name opendns \
  -p 53:53/udp -p 53:53/tcp -p 8080:8080 \
  -v $(pwd)/opendns.conf:/etc/opendns/opendns.conf \
  -v $(pwd)/data:/etc/opendns/data \
  opendns
```

多阶段构建详情见 [Dockerfile](./Dockerfile)。

### 命令行参数

| 参数 | 说明 |
| --- | --- |
| `-c, --config <PATH>` | 指定 `dnsmasq` 风格配置文件路径（默认：`opendns.conf`） |
| `--port <PORT>` | 覆盖 DNS 监听端口 |
| `--webui-listen <ADDR>` | 覆盖 WebUI 监听地址（例如 `0.0.0.0:8080`） |
| `--check-config` | 校验配置文件并退出 |

## 路线图

- **Phase 1（已完成）**：DNS 服务、4 层乐观缓存、主动预取、快照持久化、UDP/TCP/DoT/DoH 多上游、GeoSite 分流、拦截规则、双语内嵌 React WebUI
- **Phase 2（已完成）**：DHCPv4 服务器（DORA、静态 MAC 绑定、租约持久化、Authoritative NAK）、DHCPv6 服务器（有状态 `IA_NA` / Rapid Commit 与无状态 `INFORMATION_REQUEST`）、IPv6 RA 路由器通告 / SLAAC（`M`/`O`/`A`/`L` 标志、RDNSS、DNSSL、MTU、Linux RS 响应），以及租约主机名自动注入本地 DNS 与 PTR 反查（支持 `ra-names` EUI-64）

## 许可证

MIT — 详见 [LICENSE](./LICENSE)。
