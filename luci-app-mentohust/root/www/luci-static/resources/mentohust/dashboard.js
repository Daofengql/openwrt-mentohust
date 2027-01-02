(function() {
	'use strict';
	var cfg = window.MH_CFG || {};

	function esc(s) {
		return String(s == null ? '' : s)
			.replace(/&/g, '&amp;').replace(/</g, '&lt;')
			.replace(/>/g, '&gt;').replace(/"/g, '&quot;');
	}

	function fmtUptime(sec) {
		sec = parseInt(sec || 0, 10);
		if (sec <= 0) return '-';
		var d = Math.floor(sec / 86400);
		var h = Math.floor((sec % 86400) / 3600);
		var m = Math.floor((sec % 3600) / 60);
		var s = sec % 60;
		var parts = [];
		if (d > 0) parts.push(d + '天');
		if (h > 0 || d > 0) parts.push(h + '时');
		parts.push(m + '分' + s + '秒');
		return parts.join(' ');
	}

	function statusLabel(st) {
		var map = {
			active: '当前使用',
			idle: '待命',
			cooldown: '冷却中',
			disabled: '异常暂停',
			outside_schedule: '不在时段'
		};
		return map[st] || st || '-';
	}

	function renderAccounts(data) {
		var accs = data.accounts || [];
		var wrap = document.getElementById('mh_acc_table_wrap');
		var swBox = document.getElementById('mh_switcher_box');
		var sel = document.getElementById('mh_acc_select');

		if (!accs.length) {
			if (wrap) wrap.innerHTML = '<span class="mh-meta">暂无运行期账号数据（服务未启动或未配置账号）</span>';
			if (swBox) swBox.style.display = 'none';
			return;
		}

		var rows = '<table class="mh-table"><thead><tr>' +
			'<th>#</th><th>备注</th><th>用户名</th><th>绑定 MAC</th><th>MTU</th><th>时段</th><th>状态</th><th>失败</th><th>最近提示</th>' +
			'</tr></thead><tbody>';
		var enabledCount = 0;
		var prevSel = sel ? sel.value : '';
		var opts = '';

		for (var i = 0; i < accs.length; i++) {
			var a = accs[i];
			var stText = statusLabel(a.status);
			if (a.status === 'cooldown' && a.cooldown_remaining > 0) {
				stText += ' (' + a.cooldown_remaining + 's)';
			}
			rows += '<tr><td>' + (i + 1) + '</td><td>' + esc(a.label) + '</td><td>' + esc(a.username) +
				'</td><td class="mh-mono">' + esc(a.mac || '默认') + '</td><td>' + esc(a.mtu > 0 ? a.mtu : '自动') +
				'</td><td>' + esc(a.schedule || '全天') +
				'</td><td>' + esc(stText) + '</td><td>' + esc(a.fail_count) +
				'</td><td>' + esc(a.last_error || '-') + '</td></tr>';
			if (a.enabled) {
				enabledCount++;
				opts += '<option value="' + esc(a.id) + '">' + esc(a.label) + ' (' + esc(a.username) + ')</option>';
			}
		}
		rows += '</tbody></table>';
		if (wrap) wrap.innerHTML = rows;

		if (swBox && sel) {
			if (enabledCount > 1 && data.running) {
				swBox.style.display = 'flex';
				if (sel.innerHTML !== opts) {
					sel.innerHTML = opts;
					if (prevSel) sel.value = prevSel;
				}
			} else {
				swBox.style.display = 'none';
			}
		}
	}

	function renderStatus(data) {
		var badge = document.getElementById('mh_badge');
		if (!badge || !data) return;

		var st = data.state || 'stopped';
		var cls = 'mh-badge mh-badge-muted';
		if (st === 'online') cls = 'mh-badge mh-badge-online';
		else if (st === 'bypass') cls = 'mh-badge mh-badge-bypass';
		else if (st === 'starting' || st === 'identity' || st === 'challenge' || st === 'dhcp' || st === 'sleep')
			cls = 'mh-badge mh-badge-warn';
		else if (!data.running) cls = 'mh-badge mh-badge-error';

		badge.className = cls;
		badge.textContent = data.state_text || (data.running ? '运行中' : '未运行');

		var ver = document.getElementById('mh_version');
		if (ver) {
			ver.textContent = data.running
				? ('v' + (data.version || '?') + ' | PID ' + (data.pid || '?') + (data.backoff_sec > 0 ? (' | 退避 ' + data.backoff_sec + 's') : ''))
				: '';
		}

		var alertEl = document.getElementById('mh_server_alert');
		if (alertEl) {
			var msg = data.last_server_msg || '';
			var bill = data.last_billing_msg || '';
			if (msg || bill) {
				var ecls = data.last_error_class || 'none';
				alertEl.className = 'mh-alert' +
					((ecls === 'auth_cred' || ecls === 'balance' || ecls === 'locked' || ecls === 'mac_bind') ? ' mh-alert-err' :
					 (ecls === 'kicked' || ecls === 'off_hours') ? ' mh-alert-warn' : '');
				alertEl.textContent = (msg ? ('服务器提示：' + msg) : '') + (bill ? (' | 计费：' + bill) : '');
				alertEl.style.display = 'block';
			} else {
				alertEl.style.display = 'none';
			}
		}

		var linkEl = document.getElementById('mh_link_alert');
		if (linkEl) {
			if (data.link && data.link.has_warning && data.link.warning) {
				linkEl.textContent = '物理链路告警：' + data.link.warning;
				linkEl.style.display = 'block';
			} else {
				linkEl.style.display = 'none';
			}
		}

		var portalEl = document.getElementById('mh_portal_alert');
		if (portalEl) {
			if (data.portal_url) {
				portalEl.textContent = '检测到 Captive Portal 重定向地址：' + data.portal_url + '（如需二次认证，请前往「二次认证与联动」配置）';
				portalEl.style.display = 'block';
			} else {
				portalEl.style.display = 'none';
			}
		}

		var accEl = document.getElementById('mh_acc');
		if (accEl) {
			accEl.textContent = data.active_account_label
				? (data.active_account_label + ' (' + (data.active_username || '') + ')')
				: (data.active_username || '-');
		}
		var upEl = document.getElementById('mh_uptime');
		if (upEl) upEl.textContent = fmtUptime(data.uptime_sec);

		var netEl = document.getElementById('mh_net');
		if (netEl) netEl.textContent = (data.nic || '-') + ' / ' + (data.ip || '0.0.0.0');

		var mtuEl = document.getElementById('mh_mtu');
		if (mtuEl) {
			var curMtu = data.current_mtu || (data.mtu_info && data.mtu_info.applied_mtu) || '-';
			var srcMap = {
				auto_probe: '自动探测',
				manual_probe: '手动探测',
				account_override: '账号指定',
				bypass_probe: '直通探测',
				bypass_restore: '已恢复默认'
			};
			var mSrc = (data.mtu_info && data.mtu_info.source) ? (srcMap[data.mtu_info.source] || data.mtu_info.source) : '';
			mtuEl.textContent = curMtu + (mSrc ? (' (' + mSrc + ')') : '');
		}

		var macEl = document.getElementById('mh_macs');
		if (macEl) macEl.textContent = (data.local_mac || '-') + ' -> ' + (data.server_mac || '-');

		var prEl = document.getElementById('mh_probe');
		if (prEl) {
			var pSt = data.last_probe_status === 'ok' ? '正常' : (data.last_probe_status === 'portal' ? '劫持(Portal)' : '异常');
			var ms = (data.last_probe_ms >= 0) ? (data.last_probe_ms + 'ms') : '-';
			prEl.textContent = pSt + ' (' + ms + ') ' + (data.last_probe_target || '');
		}

		var qosEl = document.getElementById('mh_qos');
		if (qosEl) {
			var q = data.qos;
			if (q && q.samples > 0) {
				var avgStr = (q.avg_rtt_ms >= 0) ? (q.avg_rtt_ms + 'ms') : '-';
				qosEl.textContent = avgStr + ' / 丢包 ' + (q.loss_pct || 0) + '% (' + q.samples + '样本)';
			} else {
				qosEl.textContent = '-';
			}
		}

		var cntEl = document.getElementById('mh_counters');
		if (cntEl) {
			cntEl.textContent = (data.reauth_count || 0) + ' / ' + (data.switch_count || 0) + ' / ' + (data.soft_reset_count || 0);
		}

		renderAccounts(data);
	}

	function refreshLog() {
		var filterEl = document.getElementById('mh_log_filter');
		var level = filterEl ? filterEl.value : 'all';
		XHR.get(cfg.logUrl + '?level=' + encodeURIComponent(level), null, function(x, data) {
			var pre = document.getElementById('mh_log');
			if (!pre || !data) return;
			var nearBottom = (pre.scrollHeight - pre.scrollTop - pre.clientHeight) < 40;
			pre.textContent = data.log || '(暂无日志)';
			if (nearBottom) pre.scrollTop = pre.scrollHeight;
		});
	}

	function reconnect(btn, hard) {
		var oldVal = btn.value;
		btn.disabled = true;
		btn.value = hard ? '正在重启...' : '正在热重连...';
		XHR.post(cfg.reconnectUrl, { token: cfg.token, hard: hard ? '1' : '0' }, function() {
			setTimeout(function() {
				btn.disabled = false;
				btn.value = oldVal;
				refreshLog();
			}, 1500);
		});
	}

	function switchAccount(btn) {
		var sel = document.getElementById('mh_acc_select');
		var msg = document.getElementById('mh_switch_msg');
		if (!sel || !sel.value) return;
		btn.disabled = true;
		if (msg) msg.textContent = '正在发送切号信号...';
		XHR.post(cfg.switchUrl, { token: cfg.token, target: sel.value }, function(x, data) {
			btn.disabled = false;
			if (msg) msg.textContent = (data && data.ok) ? '已触发切换，请观察状态与日志' : '切换失败（服务可能未运行）';
			setTimeout(refreshLog, 1200);
		});
	}

	window.mhDashboard = {
		refreshLog: refreshLog,
		reconnect: reconnect,
		switchAccount: switchAccount
	};

	XHR.poll(2, cfg.statusUrl, null, function(x, data) { renderStatus(data); });
	XHR.poll(3, cfg.logUrl, null, function() { refreshLog(); });
	refreshLog();
})();
