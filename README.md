# openwrt-mentohust

自维护的 OpenWrt **MentoHUST** 锐捷校园网整合仓库与 `opkg` 多架构软件源（v0.5.0 模块化架构），包含：

- **`mentohust` (`0.5.0-1`)**：模块化改造版核心认证守护进程
  - **免认证环境自动直通待机**：将路由器带回家庭/酒店/热点等无需 802.1X 认证的环境时，若外网已通则自动进入静默待机，不刷认证包、不改 MAC、不重置网口；回到校园网后自动唤醒
  - **不限数量 N 个账号池 + QoS 劣化自动切号**：支持优先级故障转移、**高延迟/高丢包出口劣化自动切号**、独立账号绑定 MAC 与 MTU 自动切换、分时段轮换及 LuCI 快捷切号（`SIGUSR2`）
  - **路径 MTU 自动探测与 `fw4` MSS 钳制（`--probe-mtu`）**：内置 Linux `IP_PMTUDISC_DO`（DF 位）+ RFC 1191 `Fragmentation Needed` Next-Hop MTU 解析 + 二分搜索引擎，解决不同账号/MAC 路由出口 MTU 差异（如 1492/1480）导致的 SSL 握手卡顿与高丢包；免认证家用网络自动恢复 1500
  - **物理链路异常监测**：实时检测 WAN 口半双工协商、千兆跌百兆、RX/TX 硬件误码突增并触发仪表盘与推送告警
  - **防代理干扰的掉线探测 & Portal URL 捕获**：`SO_BINDTODEVICE` 绑定 WAN 网卡直连探测，支持 **HTTP 204 Captive Portal 劫持检测与重定向 URL 捕获** + TCP 443 回退 + ICMP
  - **被顶号智能策略 / 熄灯休眠 / 指数退避 / 僵死软重置 / 遥测钩子**：UTF-8 服务器提示分类、防互踢退让或切号、熄灯休眠与准点唤醒、每日定时刷新、限频 WAN 软重置、原子 `/var/run/mentohust.state` 与无阻塞 double-fork 钩子
- **`luci-app-mentohust` (`1.2.0-1`)**：模块化 6 标签 LuCI 管理界面与系统联动套件
  - **6 个独立页面**：状态与日志仪表盘、账号池与 QoS 优选、基础与防掉线（网卡下拉带实时速率/IP + `data.mpf` 上传）、二次认证与联动（Web Portal 可视化模板 + IPv6 `wan6` 刷新 + IP 变更清理 `conntrack`/重载 `dnsmasq`/联动 OpenClash 等服务）、防检测/MTU/通知与配置一键备份恢复、校园网一键诊断（含 IPv6 假地址检测、国内 DoH/443 封锁矩阵与 `.txt` 报告下载）
  - **热插拔与 `fw4` 套件**：WAN `hotplug` 秒级 `SIGUSR1` 热重连；`fw4/nftables` 出口 IPv4 TTL=64 & IPv6 Hop-Limit=64、**局域网 NTP (UDP 123) 透明重定向到本机**、WAN DHCP 随机桌面主机名伪装、HTTP `Date` 辅助校时
- **`luci-i18n-mentohust-zh-cn` (`1.2.0-1`)**：完整简体中文语言包（纯 Python `po2lmo` 编译）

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
│       ├── probe.c/.h         # SO_BINDTODEVICE + HTTP 204 / Portal URL / TCP / ICMP 探测
│       ├── mtu_probe.c/.h     # DF-bit + RFC 1191 + 二分搜索路径 MTU 探测引擎
│       ├── qos_monitor.c/.h   # 出口延迟/丢包滑窗监控与劣化切号判定
│       ├── link_health.c/.h   # 物理网口速率跌落 / 半双工 / 硬件误码监测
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
│       ├── usr/lib/mentohust/         # common / runtime_gen / net_helper / mtu_apply / ipv6_helper / proxy_sync / portal_auth / anti_detect / notify / hook / config_backup / diag
│       ├── usr/lib/lua/luci/          # controller + 4 CBI models + modular views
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
