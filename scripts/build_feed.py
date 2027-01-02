#!/usr/bin/env python3
"""Build OpenWrt .ipk packages (mentohust, luci-app-mentohust, zh-cn i18n) and opkg feed."""

import argparse
import gzip
import hashlib
import html
import io
import json
import os
import struct
import tarfile
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
NOW = int(os.environ.get("SOURCE_DATE_EPOCH", "1767366000"))
FEED_DOMAIN = "https://openwrt-mentohust.pages.dev"


def sfh_hash(data: bytes, init: int | None = None) -> int:
    """Exact port of OpenWrt lib/lmo.c sfh_hash (Paul Hsieh SuperFastHash)."""
    length = len(data)
    if length <= 0:
        return 0
    h = (length if init is None else init) & 0xFFFFFFFF
    rem = length & 3
    n = length >> 2
    idx = 0
    for _ in range(n):
        lo = data[idx] | (data[idx + 1] << 8)
        hi = data[idx + 2] | (data[idx + 3] << 8)
        h = (h + lo) & 0xFFFFFFFF
        tmp = (((hi << 11) & 0xFFFFFFFF) ^ h) & 0xFFFFFFFF
        h = (((h << 16) & 0xFFFFFFFF) ^ tmp) & 0xFFFFFFFF
        idx += 4
        h = (h + (h >> 11)) & 0xFFFFFFFF

    if rem == 3:
        lo = data[idx] | (data[idx + 1] << 8)
        sc = struct.unpack("b", data[idx + 2 : idx + 3])[0]
        h = (h + lo) & 0xFFFFFFFF
        h = (h ^ ((h << 16) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h ^ ((sc << 18) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h + (h >> 11)) & 0xFFFFFFFF
    elif rem == 2:
        lo = data[idx] | (data[idx + 1] << 8)
        h = (h + lo) & 0xFFFFFFFF
        h = (h ^ ((h << 11) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h + (h >> 17)) & 0xFFFFFFFF
    elif rem == 1:
        sc = struct.unpack("b", data[idx : idx + 1])[0]
        h = (h + sc) & 0xFFFFFFFF
        h = (h ^ ((h << 10) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h + (h >> 1)) & 0xFFFFFFFF

    h = (h ^ ((h << 3) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 5)) & 0xFFFFFFFF
    h = (h ^ ((h << 4) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 17)) & 0xFFFFFFFF
    h = (h ^ ((h << 25) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 6)) & 0xFFFFFFFF
    return h


def _unescape_po_quoted(line: str) -> str:
    start = line.find('"')
    if start < 0:
        return ""
    out = []
    i = start + 1
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            nxt = line[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "t":
                out.append("\t")
            elif nxt == "r":
                out.append("\r")
            elif nxt in ('"', "\\"):
                out.append(nxt)
            else:
                out.append(ch)
                out.append(nxt)
            i += 2
        elif ch == '"':
            break
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def compile_po_to_lmo(po_path: Path) -> bytes:
    """Pure-Python compiler matching OpenWrt modules/luci-base/src/po2lmo.c."""
    lines = po_path.read_text(encoding="utf-8").splitlines()
    pairs: list[tuple[str, str]] = []
    cur_field = None
    msgid_parts: list[str] = []
    msgstr_parts: list[str] = []

    def flush():
        nonlocal msgid_parts, msgstr_parts
        if msgid_parts or msgstr_parts:
            k = "".join(msgid_parts)
            v = "".join(msgstr_parts)
            if k and v:
                pairs.append((k, v))
        msgid_parts = []
        msgstr_parts = []

    for raw in lines:
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("msgid "):
            flush()
            cur_field = "id"
            msgid_parts.append(_unescape_po_quoted(s[6:]))
        elif s.startswith("msgstr "):
            cur_field = "str"
            msgstr_parts.append(_unescape_po_quoted(s[7:]))
        elif s.startswith('"'):
            if cur_field == "id":
                msgid_parts.append(_unescape_po_quoted(s))
            elif cur_field == "str":
                msgstr_parts.append(_unescape_po_quoted(s))
    flush()

    data_buf = bytearray()
    index_entries: list[tuple[int, int, int, int]] = []
    offset = 0
    for k, v in pairs:
        kb = k.encode("utf-8")
        vb = v.encode("utf-8")
        key_id = sfh_hash(kb)
        val_id = sfh_hash(vb)
        if key_id == val_id:
            continue
        pad = (4 - (len(vb) % 4)) % 4
        data_buf.extend(vb)
        data_buf.extend(b"\x00" * pad)
        index_entries.append((key_id, val_id, offset, len(vb)))
        offset += len(vb) + pad

    index_entries.sort(key=lambda item: item[0])
    out = bytearray(data_buf)
    for key_id, val_id, off, length in index_entries:
        out.extend(struct.pack(">IIII", key_id, val_id, off, length))
    out.extend(struct.pack(">I", offset))
    return bytes(out)


def make_tar_gz(entries: list[tuple[str, bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=NOW) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            seen_dirs: set[str] = set()
            for arcname, content, mode in entries:
                parts = arcname.strip("/").split("/")
                for i in range(1, len(parts)):
                    d = "./" + "/".join(parts[:i])
                    if d not in seen_dirs:
                        seen_dirs.add(d)
                        di = tarfile.TarInfo(name=d)
                        di.type = tarfile.DIRTYPE
                        di.mode = 0o755
                        di.uid = 0
                        di.gid = 0
                        di.uname = "root"
                        di.gname = "root"
                        di.mtime = NOW
                        tf.addfile(di)
                ti = tarfile.TarInfo(name="./" + arcname.lstrip("./"))
                ti.size = len(content)
                ti.mode = mode
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "root"
                ti.mtime = NOW
                tf.addfile(ti, io.BytesIO(content))
    return buf.getvalue()


def make_ipk(output_path: Path, control_entries: list[tuple[str, bytes, int]], data_entries: list[tuple[str, bytes, int]]) -> bytes:
    control_tgz = make_tar_gz(control_entries)
    data_tgz = make_tar_gz(data_entries)
    ipk_bytes = make_tar_gz([
        ("debian-binary", b"2.0\n", 0o644),
        ("control.tar.gz", control_tgz, 0o644),
        ("data.tar.gz", data_tgz, 0o644),
    ])
    output_path.write_bytes(ipk_bytes)
    print(f"Built {output_path} ({len(ipk_bytes)} bytes)")
    return ipk_bytes


DEFAULT_POSTINST = b"""#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_postinst $0 $@
"""

DEFAULT_PRERM = b"""#!/bin/sh
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_prerm $0 $@
"""


def build_arch(arch: str, bin_path: Path, out_root: Path, version: str, luci_version: str) -> dict:
    arch_dir = out_root / arch
    arch_dir.mkdir(parents=True, exist_ok=True)
    packages_meta = []

    # 1. mentohust
    bin_data = bin_path.read_bytes()
    mh_ctrl = (
        f"Package: mentohust\n"
        f"Version: {version}\n"
        f"Depends: libc, libpcap1\n"
        f"Section: net\n"
        f"Architecture: {arch}\n"
        f"Installed-Size: {len(bin_data)}\n"
        f"Description: A Ruijie Client Daemon (v0.5.0 modular build with N-account pool,\n"
        f" QoS failover, MAC/MTU auto-probing, travel no-auth bypass, link health monitor,\n"
        f" bound HTTP 204/TCP drop detection, curfew sleep, backoff, soft-reset and hooks).\n"
    )
    mh_name = f"mentohust_{version}_{arch}.ipk"
    mh_bytes = make_ipk(
        arch_dir / mh_name,
        [
            ("control", mh_ctrl.encode("utf-8"), 0o644),
            ("postinst", DEFAULT_POSTINST, 0o755),
            ("prerm", DEFAULT_PRERM, 0o755),
        ],
        [("usr/sbin/mentohust", bin_data, 0o755)],
    )
    packages_meta.append((mh_name, mh_ctrl, mh_bytes))

    # 2. luci-app-mentohust (auto-discover all files under luci-app-mentohust/root)
    luci_root = BASE / "luci-app-mentohust" / "root"
    luci_data = []
    luci_size = 0
    exec_prefixes = ("etc/init.d/", "etc/hotplug.d/", "etc/uci-defaults/", "usr/lib/mentohust/")
    for p in sorted(luci_root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(luci_root).as_posix()
        mode = 0o755 if (rel.startswith(exec_prefixes) or rel.endswith(".sh")) else 0o644
        raw = p.read_bytes().replace(b"\r\n", b"\n")
        luci_size += len(raw)
        luci_data.append((rel, raw, mode))
    luci_ctrl = (
        f"Package: luci-app-mentohust\n"
        f"Version: {luci_version}\n"
        f"Depends: libc, mentohust (>= {version})\n"
        f"Section: luci\n"
        f"Maintainer: Daofengql\n"
        f"Architecture: all\n"
        f"Installed-Size: {luci_size}\n"
        f"Description: LuCI support for MentoHUST (Modular 6-tab UI with live dashboard,\n"
        f" N-account pool, QoS failover, Web Portal auth, IPv6/proxy sync, fw4 TTL/NTP/MSS,\n"
        f" DoH block matrix diagnostics and config backup/restore).\n"
    )
    luci_postinst_pkg = (
        b'[ -n "${IPKG_INSTROOT}" ] || {\n'
        b'\t[ -f /etc/uci-defaults/luci-mentohust ] && (. /etc/uci-defaults/luci-mentohust) && rm -f /etc/uci-defaults/luci-mentohust\n'
        b'\trm -f /tmp/luci-indexcache\n'
        b'\trm -rf /tmp/luci-modulecache/\n'
        b'\tkillall -HUP rpcd 2>/dev/null || true\n'
        b'\texit 0\n'
        b'}\n'
    )
    luci_name = f"luci-app-mentohust_{luci_version}_all.ipk"
    luci_bytes = make_ipk(
        arch_dir / luci_name,
        [
            ("control", luci_ctrl.encode("utf-8"), 0o644),
            ("conffiles", b"/etc/config/mentohust\n", 0o644),
            ("postinst", DEFAULT_POSTINST, 0o755),
            ("postinst-pkg", luci_postinst_pkg, 0o755),
            ("prerm", DEFAULT_PRERM, 0o755),
        ],
        luci_data,
    )
    packages_meta.append((luci_name, luci_ctrl, luci_bytes))

    # 3. luci-i18n-mentohust-zh-cn
    po_path = BASE / "luci-app-mentohust" / "po" / "zh_Hans" / "mentohust.po"
    lmo_bytes = compile_po_to_lmo(po_path)
    i18n_defaults = (
        "#!/bin/sh\n"
        "uci -q batch <<-EOF >/dev/null\n"
        "\tset luci.languages.zh_cn='简体中文 (Chinese Simplified)'\n"
        "\tcommit luci\n"
        "EOF\n"
        "exit 0\n"
    ).encode("utf-8")
    i18n_size = len(lmo_bytes) + len(i18n_defaults)
    i18n_ctrl = (
        f"Package: luci-i18n-mentohust-zh-cn\n"
        f"Version: {luci_version}\n"
        f"Depends: libc, luci-app-mentohust\n"
        f"Section: luci\n"
        f"Maintainer: Daofengql\n"
        f"Architecture: all\n"
        f"Installed-Size: {i18n_size}\n"
        f"Description: Translation for luci-app-mentohust - Simplified Chinese (zh-cn).\n"
    )
    i18n_postinst_pkg = (
        b'[ -n "${IPKG_INSTROOT}" ] || {\n'
        b'\t[ -f /etc/uci-defaults/luci-i18n-mentohust-zh-cn ] && (. /etc/uci-defaults/luci-i18n-mentohust-zh-cn) && rm -f /etc/uci-defaults/luci-i18n-mentohust-zh-cn\n'
        b'\texit 0\n'
        b'}\n'
    )
    i18n_name = f"luci-i18n-mentohust-zh-cn_{luci_version}_all.ipk"
    i18n_bytes = make_ipk(
        arch_dir / i18n_name,
        [
            ("control", i18n_ctrl.encode("utf-8"), 0o644),
            ("postinst", DEFAULT_POSTINST, 0o755),
            ("postinst-pkg", i18n_postinst_pkg, 0o755),
            ("prerm", DEFAULT_PRERM, 0o755),
        ],
        [
            ("etc/uci-defaults/luci-i18n-mentohust-zh-cn", i18n_defaults, 0o755),
            ("usr/lib/lua/luci/i18n/mentohust.zh-cn.lmo", lmo_bytes, 0o644),
        ],
    )
    packages_meta.append((i18n_name, i18n_ctrl, i18n_bytes))

    # Build Packages & Packages.gz
    stanzas = []
    index_rows = []
    for fname, ctrl, raw in packages_meta:
        sha = hashlib.sha256(raw).hexdigest()
        size = len(raw)
        lines = [line for line in ctrl.strip("\n").splitlines()]
        # Insert Filename, Size, SHA256sum before Description
        out_lines = []
        inserted = False
        for line in lines:
            if line.startswith("Description:") and not inserted:
                out_lines.append(f"Filename: {fname}")
                out_lines.append(f"Size: {size}")
                out_lines.append(f"SHA256sum: {sha}")
                inserted = True
            out_lines.append(line)
        if not inserted:
            out_lines.append(f"Filename: {fname}")
            out_lines.append(f"Size: {size}")
            out_lines.append(f"SHA256sum: {sha}")
        stanzas.append("\n".join(out_lines))
        index_rows.append({"filename": fname, "size": size, "sha256": sha})

    packages_txt = ("\n\n".join(stanzas) + "\n\n").encode("utf-8")
    (arch_dir / "Packages").write_bytes(packages_txt)
    with gzip.GzipFile(fileobj=(arch_dir / "Packages.gz").open("wb"), mode="wb", mtime=NOW) as gz:
        gz.write(packages_txt)

    return {"arch": arch, "packages": index_rows}


def write_index_html(out_root: Path):
    arches = sorted([p.name for p in out_root.iterdir() if p.is_dir() and (p / "Packages").exists()])
    sections = []
    for arch in arches:
        rows = []
        pkg_text = (out_root / arch / "Packages").read_text(encoding="utf-8")
        for stanza in pkg_text.strip().split("\n\n"):
            kv = {}
            for line in stanza.splitlines():
                if ": " in line and not line.startswith(" "):
                    k, v = line.split(": ", 1)
                    kv[k] = v
            fname = kv.get("Filename", "")
            rows.append(
                f"<tr><td><a href='{html.escape(arch)}/{html.escape(fname)}'>{html.escape(fname)}</a></td>"
                f"<td>{html.escape(kv.get('Version', ''))}</td>"
                f"<td>{html.escape(kv.get('Size', ''))} B</td>"
                f"<td class='mono'>{html.escape(kv.get('SHA256sum', ''))}</td></tr>"
            )
        sections.append(
            f"<section><h2>{html.escape(arch)}</h2>"
            f"<pre>echo 'src/gz mentohust {FEED_DOMAIN}/{html.escape(arch)}' &gt;&gt; /etc/opkg/customfeeds.conf\n"
            f"sed -i 's/^option check_signature/#option check_signature/' /etc/opkg.conf\n"
            f"opkg update &amp;&amp; opkg install mentohust luci-app-mentohust luci-i18n-mentohust-zh-cn</pre>"
            f"<table><thead><tr><th>Package</th><th>Version</th><th>Size</th><th>SHA256</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></section>"
        )

    page = f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>OpenWrt MentoHUST Feed</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;max-width:980px;margin:2rem auto;padding:0 1rem;color:#1f2937;line-height:1.6}}
h1{{margin-bottom:.25rem}}
.sub{{color:#6b7280;margin-top:0}}
pre{{background:#111827;color:#e5e7eb;padding:.9rem 1rem;border-radius:8px;overflow-x:auto;font-size:.88rem}}
table{{width:100%;border-collapse:collapse;margin-top:.75rem;font-size:.9rem}}
th,td{{border-bottom:1px solid #e5e7eb;padding:.5rem .6rem;text-align:left}}
.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.75rem;word-break:break-all}}
a{{color:#2563eb;text-decoration:none}}
a:hover{{text-decoration:underline}}
</style>
</head>
<body>
<h1>OpenWrt MentoHUST opkg Feed</h1>
<p class="sub">v0.5.0 Modular Edition: N-Account Pool + QoS Failover + Per-Account MAC &amp; DF-bit Path MTU + Travel No-Auth Bypass + Web Portal + IPv6/Proxy Sync + fw4 TTL/NTP/MSS + DoH Diagnostics</p>
{''.join(sections)}
<footer><p class="sub">Source: <a href="https://github.com/Daofengql/openwrt-mentohust">github.com/Daofengql/openwrt-mentohust</a></p></footer>
</body>
</html>
"""
    (out_root / "index.html").write_text(page, encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", default="aarch64_cortex-a53")
    ap.add_argument("--bin", dest="bin_path", required=True)
    ap.add_argument("--out", default="feed")
    ap.add_argument("--version", default="0.5.0-1")
    ap.add_argument("--luci-version", default="1.2.0-1")
    args = ap.parse_args()

    out_root = Path(args.out).resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    meta = build_arch(args.arch, Path(args.bin_path).resolve(), out_root, args.version, args.luci_version)
    write_index_html(out_root)
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
