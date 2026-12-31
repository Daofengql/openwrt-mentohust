# openwrt-mentohust

自维护的 OpenWrt **MentoHUST** 锐捷认证整合仓库与 `opkg` 软件源，包含：

- **`mentohust` (`0.3.1-2`)**：改造版核心认证程序
  - 统一接入 OpenWrt `syslog`（`logread -e mentohust`），后台非 TTY 时不重复输出到 `stdout`
  - 修复 `aarch64` 下 `char` 默认无符号导致 GBK → UTF-8 服务器提示乱码的问题
  - 修复 `formatIP()` 共用静态缓冲区导致的日志 IP 覆盖问题
  - 重做事件循环：移除 `SIGALRM` 内非异步信号安全调用，改为 `poll` + `pcap_dispatch` + `CLOCK_MONOTONIC`
  - 增强掉线检测：默认 `0.0.0.0` 时每 60 秒执行 TCP 443 探测（`223.6.6.6` / `1.12.12.12` / `120.53.53.53`），连续失败自动重认证；填写具体 IP 时改用带校验和与 PID 校验的 ICMP 探测
  - 复用 `netifd` 管理的 DHCP 地址，避免 `udhcpc: SIOCGIFINDEX` 冲突报错
  - 动态加载 `libpcap.so.1`（`-ldl`），仅强依赖 `libc.so`
- **`luci-app-mentohust` (`1.0.1-1`)**：LuCI Web 管理界面
  - 新增实时日志框（每 3 秒自动刷新 `logread -e mentohust`）、**重新认证** 与 **刷新日志** 按钮
  - 启动脚本移除暴力 `kill -9`，改为 `procd` 发送 `SIGTERM` 优雅下线并补齐参数引号
  - 修复 `postinst-pkg` 重复执行 `uci-defaults` 的提示
- **`luci-i18n-mentohust-zh-cn` (`1.0.1-1`)**：简体中文语言包（纯 Python `po2lmo` 生成）

---

## 一键配置 OpenWrt 软件源

软件源地址：`https://opkg.silverdragon.cn`（Cloudflare Pages 托管，国内直连友好）

以 `aarch64_cortex-a53`（例如 Cudy TR3000）为例：

```sh
echo 'src/gz mentohust https://opkg.silverdragon.cn/aarch64_cortex-a53' >> /etc/opkg/customfeeds.conf
sed -i 's/^option check_signature/#option check_signature/' /etc/opkg.conf
opkg update
opkg install mentohust luci-app-mentohust luci-i18n-mentohust-zh-cn
```

> 说明：由于自建源未使用 OpenWrt 官方私钥签名，安装前需注释 `/etc/opkg.conf` 中的 `option check_signature`（若已注释可忽略）。

## 手动下载 `.ipk` 安装

可从 [GitHub Releases](https://github.com/Daofengql/openwrt-mentohust/releases) 或 `https://opkg.silverdragon.cn/` 下载三个 `.ipk` 后上传至路由器 `/tmp`：

```sh
opkg install /tmp/mentohust_*.ipk /tmp/luci-app-mentohust_*.ipk /tmp/luci-i18n-mentohust-zh-cn_*.ipk
```

## 本地打包软件源

```bash
python3 scripts/build_feed.py \
  --arch aarch64_cortex-a53 \
  --bin build/aarch64_cortex-a53/mentohust \
  --out feed
```

输出目录结构：

```text
feed/
├── index.html
└── aarch64_cortex-a53/
    ├── Packages
    ├── Packages.gz
    ├── mentohust_0.3.1-2_aarch64_cortex-a53.ipk
    ├── luci-app-mentohust_1.0.1-1_all.ipk
    └── luci-i18n-mentohust-zh-cn_1.0.1-1_all.ipk
```

## GitHub Actions 自动多架构发布

仓库内置 `.github/workflows/build-feed.yml`，推送 `main` 或 `v*` 标签时会自动使用 Bootlin musl 工具链编译 `aarch64_cortex-a53`、`x86_64`、`mipsel_24kc`、`arm_cortex-a7_neon-vfpv4` 四个架构并生成完整 `feed/`。

如需让 CI 自动部署到 Cloudflare Pages，请在 GitHub 仓库 **Settings → Secrets and variables → Actions** 中配置：
- `CLOUDFLARE_API_TOKEN`（需具备 Cloudflare Pages Edit 权限）
- `CLOUDFLARE_ACCOUNT_ID`
