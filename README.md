# openwrt-mentohust

自维护的 OpenWrt **MentoHUST** 锐捷校园网整合仓库与 `opkg` 多架构软件源（v0.4.0 模块化架构），包含：

- **`mentohust` (`0.4.0-1`)**：模块化改造版核心认证守护进程
  - **免认证环境自动直通待机**：将路由器带回家庭/酒店/热点等无需 802.1X 认证的环境时，若外网已通则自动进入静默待机，不刷认证包、不改 MAC、不重置网口；回到校园网后自动唤醒
  - **不限数量 N 个账号池**：支持优先级自动故障转移、独立账号绑定 MAC 自动切换（切换后自动重建 pcap 过滤器并刷新 DHCP）、**独立账号指定 MTU / 自动路径 MTU 探测**、分时段自动轮换及 LuCI 快捷切号（`SIGUSR2`）
  - **路径 MTU 自动探测与 `fw4` MSS 钳制（`--probe-mtu`）**：内置 Linux `IP_PMTUDISC_DO`（DF 位）+ RFC 1191 `Fragmentation Needed` Next-Hop MTU 解析 + 二分搜索引擎，解决不同账号/MAC 路由出口 MTU 差异（如 1492/1480）导致的 SSL 握手卡顿与高丢包；支持单账号覆盖及免认证家用网络自动恢复 1500
  - **被顶号智能策略与错误分类**：解析锐捷/赛尔 UTF-8 服务器提示，精准区分欠费、密码错、MAC 绑定错、非上网时段与被顶号冲突；支持自动切到下一个空闲账号或冷却退让避免互踢锁号
  - **防代理干扰的掉线探测**：`SO_BINDTODEVICE` 绑定 WAN 网卡直连发出探测，支持 **HTTP 204 Captive Portal 劫持检测** + TCP 443 回退 + ICMP（带校验和与 PID 校验）
  - **熄灯休眠 / 定时唤醒 / 指数退避 / 僵死软重置**：支持熄灯断网窗口暂停认证、每日定时重认证、指数退避重试，以及墙口僵死时的限频 WAN 软重置（虚拟拔插网线）
  - **事件驱动与遥测**：`poll` + `pcap_dispatch` + `CLOCK_MONOTONIC` 事件循环、`SIGUSR1` 热重连、原子写入 `/var/run/mentohust.state`、内存环形指标 `/tmp/mentohust_metrics.jsonl` 与无阻塞 double-fork 钩子派发
  - **OpenWrt 24.10 适配**：动态 `ubus` 接口查找（不硬编码 `wan`）、`ip neigh replace` 网关静态 ARP、动态加载 `libpcap.so.1`（仅强依赖 `libc.so`）
- **`luci-app-mentohust` (`1.1.0-1`)**：模块化多标签 LuCI 管理界面与系统联动套件
  - **5 个独立页面**：状态与日志仪表盘、账号池、基础与防掉线（含 `data.mpf` 上传）、防检测与通知、校园网一键诊断与 24h 脱敏质量报告
  - **热插拔联动**：`/etc/hotplug.d/iface/99-mentohust` 监听 WAN 口 `ifup/ifupdate` 秒级发送 `SIGUSR1` 热重连
  - **防检测与辅助模块（全独立可选开关）**：OpenWrt 24.10 `fw4/nftables` 出口 IPv4 TTL=64 & IPv6 Hop-Limit=64、WAN DHCP Hostname/VendorID 伪装、封 UDP 123 时的 HTTP `Date` 辅助校时
  - **内置消息推送与钩子**：支持 Bark / 飞书 / 钉钉 / Server酱 / Telegram / 自定义 JSON Webhook，以及自定义 `on_auth_success` / `on_offline` / `on_account_switch` 脚本
- **`luci-i18n-mentohust-zh-cn` (`1.1.0-1`)**：完整简体中文语言包（纯 Python `po2lmo` 编译）

---

## 目录架构

```text
openwrt-mentohust/
├── mentohust/
│   ├── Makefile
│   └── src/
│       ├── mentohust.c        # 主事件循环、信号与 EAPOL 分发
│       ├── mystate.c/.h       # 状态机（含免认证直通 ID_BYPASS 与休眠 ID_SLEEP）
│       ├── runtime_cfg.c/.h   # -X 运行配置解析、输入校验与时间窗口
│       ├── account_pool.c/.h  # N 账号池、时段轮换、切号与独立 MAC 切换
│       ├── probe.c/.h         # SO_BINDTODEVICE + HTTP 204 / TCP / ICMP 探测
│       ├── mtu_probe.c/.h     # DF-bit + RFC 1191 + 二分搜索路径 MTU 探测引擎
│       ├── policy.c/.h        # 错误分类、指数退避、防顶号与软重置策略
│       ├── net_ops.c/.h       # 安全 execvp 网络操作（MAC/DHCP/ARP/软重置）
│       ├── telemetry.c/.h     # 原子状态 JSON、内存指标与异步钩子派发
│       └── myconfig.c / myfunc.c / mylog.c / mycheck.c / md5.c / myini.c / dlfunc.c / strnormalize.c
├── luci-app-mentohust/
│   ├── po/zh_Hans/mentohust.po
│   └── root/
│       ├── etc/config/mentohust
│       ├── etc/init.d/mentohust
│       ├── etc/hotplug.d/iface/99-mentohust
│       ├── etc/uci-defaults/luci-mentohust
│       ├── usr/lib/mentohust/         # common / runtime_gen / net_helper / anti_detect / notify / hook / diag
│       ├── usr/lib/lua/luci/          # controller + 3 CBI models + views
│       └── www/luci-static/resources/mentohust/  # style.css / dashboard.js / diagnostics.js
└── scripts/build_feed.py              # 多架构 .ipk 打包与 opkg 索引生成
```

---

## 一键配置 OpenWrt 软件源

默认软件源地址：`https://openwrt-mentohust.pages.dev`（Cloudflare Pages 托管，支持 `aarch64_cortex-a53`、`x86_64`、`mipsel_24kc`、`arm_cortex-a7_neon-vfpv4`）

以 `aarch64_cortex-a53`（例如 Cudy TR3000）为例：

```sh
echo 'src/gz mentohust https://openwrt-mentohust.pages.dev/aarch64_cortex-a53' >> /etc/opkg/customfeeds.conf
sed -i 's/^option check_signature/#option check_signature/' /etc/opkg.conf
opkg update
opkg install mentohust luci-app-mentohust luci-i18n-mentohust-zh-cn
```

> 说明：自建源未使用 OpenWrt 官方私钥签名，安装前需注释 `/etc/opkg.conf` 中的 `option check_signature`（若已注释可忽略）。升级时只需执行 `opkg update && opkg upgrade mentohust luci-app-mentohust luci-i18n-mentohust-zh-cn`。

## 手动下载 `.ipk` 安装

可从 [GitHub Releases](https://github.com/Daofengql/openwrt-mentohust/releases) 或 `https://openwrt-mentohust.pages.dev/` 下载对应架构的三个 `.ipk` 后上传至路由器 `/tmp`：

```sh
opkg install /tmp/mentohust_*.ipk /tmp/luci-app-mentohust_*.ipk /tmp/luci-i18n-mentohust-zh-cn_*.ipk
```

## 本地编译与打包

```bash
make -C mentohust CC=aarch64-buildroot-linux-musl-gcc STRIP=aarch64-buildroot-linux-musl-strip OUT=../build/aarch64_cortex-a53/mentohust
python3 scripts/build_feed.py \
  --arch aarch64_cortex-a53 \
  --bin build/aarch64_cortex-a53/mentohust \
  --out feed
```

## GitHub Actions 自动多架构发布

仓库内置 `.github/workflows/build-feed.yml`，推送 `main` 或 `v*` 标签时会自动使用 Bootlin musl 工具链编译 4 个架构并生成完整 `feed/`。

如需让 CI 自动部署到 Cloudflare Pages，请在 GitHub 仓库 **Settings → Secrets and variables → Actions** 中配置：
- `CLOUDFLARE_API_TOKEN`（需具备 Cloudflare Pages Edit 权限）
- `CLOUDFLARE_ACCOUNT_ID`
