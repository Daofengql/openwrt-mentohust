(function() {
	'use strict';
	var cfg = window.MH_DIAG_CFG || {};

	function esc(s) {
		return String(s == null ? '' : s)
			.replace(/&/g, '&amp;').replace(/</g, '&lt;')
			.replace(/>/g, '&gt;').replace(/"/g, '&quot;');
	}

	function item(label, val, good) {
		var cls = good === true ? 'mh-ok' : (good === false ? 'mh-bad' : '');
		return '<div class="mh-stat"><div class="mh-stat-k">' + esc(label) +
			'</div><div class="mh-stat-v ' + cls + '">' + esc(val) + '</div></div>';
	}

	function runDiag(btn) {
		var hint = document.getElementById('mh_diag_hint');
		var grid = document.getElementById('mh_diag_grid');
		btn.disabled = true;
		if (hint) hint.textContent = '正在执行链路、网关、204 及 443 直连诊断（约 5-8 秒）...';
		XHR.get(cfg.diagUrl, null, function(x, d) {
			btn.disabled = false;
			if (!d || !grid) {
				if (hint) hint.textContent = '诊断请求失败';
				return;
			}
			if (hint) hint.textContent = '诊断完成: ' + (d.time || '');
			var lw = document.getElementById('mh_diag_link_warn');
			if (lw) {
				if (d.link_warning) {
					lw.textContent = '物理链路告警：' + d.link_warning;
					lw.style.display = 'block';
				} else {
					lw.style.display = 'none';
				}
			}
			var p = d.probes || {};
			var s = d.summary_24h || {};
			var v6 = d.ipv6 || {};
			var html = '' +
				item('出口网卡 & 速率', (d.nic || '-') + ' | ' + (d.carrier ? '已插线 ' : '未插线 ') + (d.speed || ''), !!d.carrier) +
				item('WAN MTU / 实测路径 MTU', '当前 ' + (d.current_mtu || '-') + ' | 路径 ' + (d.path_mtu || 'N/A'), String(d.path_mtu || '').indexOf('失败') < 0) +
				item('WAN IPv4 / 网关', (d.ipv4 || '无') + ' -> ' + (d.gateway || '无'), d.ipv4 && d.ipv4 !== '无') +
				item('双栈 IPv6 状态', (v6.addr || '无') + ' | ' + (v6.reach || '未配置'), v6.status === 'ok' ? true : (v6.status === 'fake' ? false : undefined)) +
				item('网关 Ping (4包)', '丢包 ' + (d.gw_loss || '?') + ' | 平均 ' + (d.gw_avg || 'N/A'), d.gw_loss === '0%') +
				item('网卡误码 (RX/TX/Drop)', (d.rx_errors || 0) + ' / ' + (d.tx_errors || 0) + ' / ' + (d.rx_dropped || 0), (d.rx_errors || 0) === 0 && (d.tx_errors || 0) === 0) +
				item('系统时钟状态', d.clock_status || '-', String(d.clock_status || '').indexOf('正常') === 0) +
				item('小米 204 直连', p.miui_204 || '-', String(p.miui_204 || '').indexOf('OK') === 0) +
				item('华为 204 直连', p.hicloud_204 || '-', String(p.hicloud_204 || '').indexOf('OK') === 0) +
				item('阿里 DoH 223.6.6.6:443', p.ali_223_6_6_6_443 || '-', String(p.ali_223_6_6_6_443 || '').indexOf('OK') === 0) +
				item('阿里 DoH 223.5.5.5:443', p.ali_223_5_5_5_443 || '-', String(p.ali_223_5_5_5_443 || '').indexOf('OK') === 0) +
				item('腾讯 DoH 1.12.12.12:443', p.dnspod_1_12_12_12_443 || '-', String(p.dnspod_1_12_12_12_443 || '').indexOf('OK') === 0) +
				item('腾讯 DoH 120.53.53.53:443', p.tencent_120_53_53_53_443 || '-', String(p.tencent_120_53_53_53_443 || '').indexOf('OK') === 0) +
				item('百度 DNS 180.76.76.76:443', p.baidu_180_76_76_76_443 || '-', String(p.baidu_180_76_76_76_443 || '').indexOf('OK') === 0) +
				item('360 DoH 101.226.4.6:443', p.q360_101_226_4_6_443 || '-', String(p.q360_101_226_4_6_443 || '').indexOf('OK') === 0) +
				item('114 DNS 114.114.114.114:443', p.dns114_114_114_114_114_443 || '-', String(p.dns114_114_114_114_114_443 || '').indexOf('OK') === 0) +
				item('教育网 202.112.14.151:443', p.cernet_202_112_14_151_443 || '-', String(p.cernet_202_112_14_151_443 || '').indexOf('OK') === 0) +
				item('24h 断线 / 顶号 / 探测均值', (s.offline || 0) + ' / ' + (s.kicked || 0) + ' / ' + (s.probe_avg_ms || 'N/A'));
			grid.innerHTML = html;
			grid.style.display = 'grid';
		});
	}

	function loadReport(btn) {
		var box = document.getElementById('mh_report_box');
		btn.disabled = true;
		if (box) box.textContent = '正在生成脱敏质量报告...';
		XHR.get(cfg.reportUrl, null, function(x, d) {
			btn.disabled = false;
			if (box) box.textContent = (d && d.report) ? d.report : '生成报告失败';
		});
	}

	function copyReport(btn) {
		var box = document.getElementById('mh_report_box');
		var hint = document.getElementById('mh_diag_hint');
		if (!box || !box.textContent) return;
		var txt = box.textContent;
		if (navigator.clipboard && navigator.clipboard.writeText) {
			navigator.clipboard.writeText(txt).then(function() {
				if (hint) hint.textContent = '已复制脱敏报告到剪贴板';
			});
		} else {
			var ta = document.createElement('textarea');
			ta.value = txt;
			document.body.appendChild(ta);
			ta.select();
			document.execCommand('copy');
			document.body.removeChild(ta);
			if (hint) hint.textContent = '已复制脱敏报告到剪贴板';
		}
	}

	window.mhDiag = {
		runDiag: runDiag,
		loadReport: loadReport,
		copyReport: copyReport
	};
})();
