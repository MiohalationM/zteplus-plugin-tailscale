(function () {
  'use strict';

  var sdk = window.ZTEPlusSDK || null;
  var state = {
    status: null,
    formInitialized: false,
    forceShowLogin: false,
    pollTimer: 0,
    healthKey: '',
    busy: false
  };

  var STATE_META = {
    Running: { label: '已连入 Tailnet', cls: 'badge green' },
    NeedsLogin: { label: '等待扫码登录', cls: 'badge amber' },
    NeedsMachineAuth: { label: '等待管理员批准', cls: 'badge amber' },
    Stopped: { label: '已暂停', cls: 'badge muted' },
    Starting: { label: '启动中', cls: 'badge blue' },
    NoState: { label: '初始化中', cls: 'badge blue' },
    Unavailable: { label: '未就绪', cls: 'badge red' }
  };

  function el(id) {
    return document.getElementById(id);
  }

  function make(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function syncHeight() {
    if (sdk && typeof sdk.syncHeight === 'function') {
      sdk.syncHeight();
    }
  }

  function apiRequest(relPath, opts) {
    // Always omit leading slash so ZTEPlusSDK routes to THIS plugin's own API.
    var clean = String(relPath || '').replace(/^\/+/, '');
    if (sdk && typeof sdk.api === 'function') {
      return sdk.api(clean, opts);
    }
    return fetch(clean, Object.assign({ credentials: 'same-origin' }, opts)).then(function (res) {
      var isJSON = (res.headers.get('content-type') || '').indexOf('json') >= 0;
      return (isJSON ? res.json() : res.text()).then(function (data) {
        if (!res.ok) {
          throw new Error((data && (data.error || data.message)) || ('HTTP ' + res.status));
        }
        return data;
      });
    });
  }

  function jsonOpts(method, payload) {
    return {
      method: method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload || {})
    };
  }

  var noticeTimer = 0;
  function showNotice(msg, kind) {
    var box = el('notice');
    box.textContent = msg;
    box.className = 'hint ts-notice' + (kind ? ' ' + kind : '');
    box.hidden = false;
    if (noticeTimer) clearTimeout(noticeTimer);
    noticeTimer = setTimeout(function () {
      box.hidden = true;
      syncHeight();
    }, 6000);
    syncHeight();
  }

  function isSafeURL(raw) {
    return /^https?:\/\/[^/\s]+/i.test(String(raw || '').trim());
  }

  function formatBytes(n) {
    var v = Number(n || 0);
    if (!isFinite(v) || v <= 0) return '0 B';
    if (v < 1024) return Math.round(v) + ' B';
    if (v < 1024 * 1024) return (v / 1024).toFixed(1) + ' KB';
    if (v < 1024 * 1024 * 1024) return (v / (1024 * 1024)).toFixed(1) + ' MB';
    return (v / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
  }

  function setBusy(flag) {
    state.busy = flag;
    var ids = ['btn-primary-action', 'btn-logout', 'btn-fetch-qr', 'btn-authkey-submit', 'btn-save-settings'];
    for (var i = 0; i < ids.length; i++) {
      var node = el(ids[i]);
      if (node) node.disabled = flag;
    }
  }

  function renderStatus(data) {
    state.status = data;
    var meta = STATE_META[data.state] || { label: data.state || '未知', cls: 'badge muted' };
    var badge = el('state-badge');
    badge.className = meta.cls;
    badge.textContent = meta.label;

    var slim = data.userspace_supported === false;
    el('opt-userspace').disabled = slim;
    el('opt-userspace').hidden = slim;
    el('slim-tun-hint').hidden = !slim;
    var tunBadge = el('tun-badge');
    if (data.tun_mode_active) {
      tunBadge.hidden = false;
      if (data.tun_mode_active === 'userspace-networking') {
        tunBadge.className = 'badge amber';
        tunBadge.textContent = '用户态网络';
      } else {
        tunBadge.className = 'badge blue';
        tunBadge.textContent = 'TUN: ' + data.tun_mode_active;
      }
    } else {
      tunBadge.hidden = true;
    }

    var ips = (data.self && data.self.ips) || [];
    el('metric-ip').textContent = ips.length ? ips[0] : '-';
    el('metric-tailnet').textContent = data.tailnet || '-';
    el('metric-relay').textContent = (data.self && data.self.relay) ? String(data.self.relay).toUpperCase() : '-';

    var peers = Array.isArray(data.peers) ? data.peers : [];
    var onlineCount = 0;
    for (var i = 0; i < peers.length; i++) {
      if (peers[i].online) onlineCount++;
    }
    el('metric-peers').textContent = onlineCount + ' / ' + peers.length;

    // Primary button reflects state.
    var primaryBtn = el('btn-primary-action');
    var logoutBtn = el('btn-logout');
    if (data.state === 'Running' || data.state === 'NeedsMachineAuth') {
      primaryBtn.textContent = '暂停连接';
      primaryBtn.className = 'btn';
      primaryBtn.dataset.action = 'down';
      logoutBtn.hidden = false;
    } else if (data.state === 'Stopped') {
      primaryBtn.textContent = '恢复连接';
      primaryBtn.className = 'btn primary';
      primaryBtn.dataset.action = 'up';
      logoutBtn.hidden = false;
    } else {
      primaryBtn.textContent = '扫码登录';
      primaryBtn.className = 'btn primary';
      primaryBtn.dataset.action = 'login';
      logoutBtn.hidden = true;
    }

    renderHealth(data);

    // Login / QR card.
    var isLoggedOut = data.state === 'NeedsLogin' || data.state === 'NoState' || !!data.auth_url;
    var showLoginCard = isLoggedOut || state.forceShowLogin;
    if (data.state === 'Running' && !data.auth_url) {
      state.forceShowLogin = false;
      showLoginCard = false;
    }
    var loginCard = el('login-card');
    loginCard.hidden = !showLoginCard;
    if (showLoginCard) {
      el('login-state-badge').textContent = meta.label;
      el('login-state-badge').className = meta.cls;
      var qrImg = el('qr-img');
      var qrPlaceholder = el('qr-placeholder');
      var urlBox = el('auth-url-box');
      var openBtn = el('btn-open-auth');
      var copyBtn = el('btn-copy-auth');
      if (data.auth_url && isSafeURL(data.auth_url)) {
        if (data.auth_qr_data_uri && data.auth_qr_data_uri.indexOf('data:image/svg+xml;base64,') === 0) {
          qrImg.src = data.auth_qr_data_uri;
          qrImg.hidden = false;
          qrPlaceholder.hidden = true;
        } else {
          qrImg.hidden = true;
          qrPlaceholder.textContent = '请点击右侧链接完成绑定';
          qrPlaceholder.hidden = false;
        }
        urlBox.textContent = data.auth_url;
        urlBox.hidden = false;
        openBtn.href = data.auth_url;
        openBtn.hidden = false;
        copyBtn.hidden = false;
        el('btn-fetch-qr').textContent = '重新获取二维码';
      } else {
        qrImg.hidden = true;
        qrImg.removeAttribute('src');
        qrPlaceholder.textContent = '点击「获取绑定二维码」生成登录链接';
        qrPlaceholder.hidden = false;
        urlBox.hidden = true;
        openBtn.hidden = true;
        copyBtn.hidden = true;
        el('btn-fetch-qr').textContent = '获取绑定二维码';
      }
    }

    // Settings form population (only once automatically so user typing isn't overwritten).
    var lanCIDR = data.lan_cidr || '192.168.5.0/24';
    el('lan-cidr-badge').textContent = lanCIDR;
    el('lan-toggle-title').textContent = '广播家里局域网（' + lanCIDR + '）';
    var effRoutes = Array.isArray(data.effective_routes) ? data.effective_routes : [];
    el('effective-routes-text').textContent = '当前生效路由：' + (effRoutes.length ? effRoutes.join(', ') : '无');

    if (!state.formInitialized && data.settings) {
      populateForm(data.settings, lanCIDR);
      state.formInitialized = true;
    }

    renderPeers(peers);
    schedulePoll(data.state);
    syncHeight();
  }

  function knownHealthNote(msg) {
    var lower = String(msg || '').toLowerCase();
    if (lower.indexOf('ip forwarding is disabled') >= 0) {
      return '说明：插件已按接口开启转发以保护原厂 FFE 加速，无需 SSH 开启全局 ip_forward；确认连通后可点右侧忽略。';
    }
    if (lower.indexOf('conntrack') >= 0 && (lower.indexOf('connmark') >= 0 || lower.indexOf("couldn't find match") >= 0)) {
      return '说明：中兴原厂旧版 iptables（1.4.x）正常提示，不影响核心组网与子网路由；可点右侧忽略。';
    }
    return '';
  }

  function healthRow(msg, ignored) {
    var row = make('div', 'ts-health-row');
    var textWrap = make('div', 'ts-health-text');
    textWrap.appendChild(make('div', 'ts-health-msg', msg));
    if (ignored !== null) {
      var note = knownHealthNote(msg);
      if (note) textWrap.appendChild(make('div', 'ts-health-note', note));
    }
    row.appendChild(textWrap);
    if (ignored === null) return row;
    var btn = make('button', 'btn ghost', ignored ? '恢复' : '忽略');
    btn.type = 'button';
    btn.addEventListener('click', function () {
      btn.disabled = true;
      apiRequest('api/health/ignored', jsonOpts('PUT', { message: msg, ignored: !ignored })).then(function (data) {
        renderStatus(data);
        showNotice(ignored ? '已恢复显示该提示' : '已忽略该提示，内容变化后会重新显示', 'blue');
      }).catch(function (err) {
        btn.disabled = false;
        showNotice('操作失败：' + (err && err.message ? err.message : String(err)), 'red');
      });
    });
    row.appendChild(btn);
    return row;
  }

  function renderHealth(data) {
    var health = (Array.isArray(data.health) ? data.health : []).filter(Boolean);
    var ignored = Array.isArray(data.health_ignored) ? data.health_ignored : [];
    // Skip unchanged polls so buttons keep focus.
    var key = JSON.stringify([data.last_error || '', health, ignored]);
    if (key === state.healthKey) return;
    state.healthKey = key;

    var box = el('health-box');
    var list = el('health-ignored-list');
    box.textContent = '';
    list.textContent = '';
    // Plugin runtime errors can never be dismissed.
    if (data.last_error) box.appendChild(healthRow(data.last_error, null));
    var ignoredCount = 0;
    for (var i = 0; i < health.length; i++) {
      var isIgnored = ignored.indexOf(health[i]) >= 0;
      if (isIgnored) ignoredCount++;
      (isIgnored ? list : box).appendChild(healthRow(health[i], isIgnored));
    }
    box.hidden = !box.firstChild;
    el('health-ignored').hidden = !ignoredCount;
    el('health-ignored-title').textContent = '已忽略 ' + ignoredCount + ' 条提示';
  }

  function populateForm(settings, lanCIDR) {
    el('opt-advertise-lan').checked = !!settings.advertise_lan;
    el('opt-advertise-exit').checked = !!settings.advertise_exit_node;
    el('opt-accept-routes').checked = !!settings.accept_routes;
    el('opt-accept-dns').checked = !!settings.accept_dns;
    el('opt-hostname').value = settings.hostname || 'zteplus-router';
    el('opt-tun-mode').value = settings.tun_mode || 'auto';
    el('opt-control-url').value = settings.control_url || '';
    el('login-control-url').value = settings.control_url || '';

    var extras = [];
    var rawRoutes = Array.isArray(settings.advertise_routes) ? settings.advertise_routes : [];
    for (var i = 0; i < rawRoutes.length; i++) {
      var r = rawRoutes[i];
      if (r && r !== lanCIDR && r !== '0.0.0.0/0' && r !== '::/0') {
        extras.push(r);
      }
    }
    el('opt-extra-routes').value = extras.join(', ');
  }

  function renderPeers(peers) {
    var empty = el('peers-empty');
    var wrap = el('peers-table-wrap');
    var tbody = el('peers-tbody');
    var sumBadge = el('peers-summary-badge');

    sumBadge.textContent = peers.length + ' 台设备';
    if (!peers.length) {
      empty.hidden = false;
      wrap.hidden = true;
      tbody.textContent = '';
      return;
    }
    empty.hidden = true;
    wrap.hidden = false;
    tbody.textContent = '';

    for (var i = 0; i < peers.length; i++) {
      var p = peers[i];
      var tr = document.createElement('tr');

      var tdName = document.createElement('td');
      tdName.appendChild(make('div', 'ts-peer-name', p.hostname || p.id || '-'));
      if (p.dns_name) {
        tdName.appendChild(make('div', 'ts-peer-sub mono', p.dns_name));
      }
      tr.appendChild(tdName);

      var tdIP = make('td', 'mono', (p.ips && p.ips.length) ? p.ips[0] : '-');
      tr.appendChild(tdIP);

      tr.appendChild(make('td', '', p.os || '-'));

      var tdStatus = document.createElement('td');
      tdStatus.appendChild(make('span', p.online ? 'badge green' : 'badge muted', p.online ? '在线' : '离线'));
      tr.appendChild(tdStatus);

      var tdConn = document.createElement('td');
      if (!p.online) {
        tdConn.appendChild(make('span', 'badge muted', '离线'));
      } else if (p.direct) {
        var directBadge = make('span', 'badge green', 'P2P 直连');
        if (p.cur_addr) directBadge.title = p.cur_addr;
        tdConn.appendChild(directBadge);
      } else {
        var relayLabel = p.relay ? ('DERP 中继 · ' + String(p.relay).toUpperCase()) : 'DERP 中继';
        tdConn.appendChild(make('span', 'badge amber', relayLabel));
      }
      tr.appendChild(tdConn);

      tr.appendChild(make('td', 'mono', formatBytes(p.rx_bytes) + ' / ' + formatBytes(p.tx_bytes)));
      tbody.appendChild(tr);
    }
  }

  function schedulePoll(backendState) {
    if (state.pollTimer) {
      clearTimeout(state.pollTimer);
      state.pollTimer = 0;
    }
    if (document.hidden) return;
    var interval = (backendState === 'NeedsLogin' || backendState === 'Starting' || backendState === 'NoState' || backendState === 'Unavailable')
      ? 2500
      : 6000;
    state.pollTimer = setTimeout(function () {
      refreshStatus(true);
    }, interval);
  }

  function refreshStatus(silent) {
    return apiRequest('api/status').then(function (data) {
      renderStatus(data);
    }).catch(function (err) {
      if (!silent) {
        showNotice('读取状态失败：' + (err && err.message ? err.message : String(err)), 'red');
      }
      var badge = el('state-badge');
      badge.className = 'badge red';
      badge.textContent = '连接异常';
      schedulePoll('Unavailable');
    });
  }

  function triggerInteractiveLogin(controlURL) {
    state.forceShowLogin = true;
    setBusy(true);
    var payload = { control_url: controlURL };
    return apiRequest('api/login', jsonOpts('POST', payload)).then(function (res) {
      el('opt-control-url').value = controlURL;
      showNotice(res.message || '已发起扫码登录', 'blue');
      return refreshStatus(true);
    }).catch(function (err) {
      showNotice('发起登录失败：' + (err && err.message ? err.message : String(err)), 'red');
    }).then(function () {
      setBusy(false);
    });
  }

  function onPrimaryAction() {
    var action = el('btn-primary-action').dataset.action || 'login';
    if (action === 'login') {
      triggerInteractiveLogin(el('login-control-url').value.trim());
      return;
    }
    setBusy(true);
    var path = action === 'down' ? 'api/down' : 'api/up';
    var okMsg = action === 'down' ? '已暂停 Tailscale 连接' : '已恢复 Tailscale 连接';
    apiRequest(path, jsonOpts('POST', {})).then(function (data) {
      renderStatus(data);
      showNotice(okMsg, 'blue');
    }).catch(function (err) {
      showNotice('操作失败：' + (err && err.message ? err.message : String(err)), 'red');
    }).then(function () {
      setBusy(false);
    });
  }

  function onLogout() {
    setBusy(true);
    apiRequest('api/logout', jsonOpts('POST', {})).then(function (data) {
      state.forceShowLogin = true;
      renderStatus(data);
      showNotice('已退出登录并清除设备会话', 'amber');
    }).catch(function (err) {
      showNotice('退出登录失败：' + (err && err.message ? err.message : String(err)), 'red');
    }).then(function () {
      setBusy(false);
    });
  }

  function onAuthKeySubmit(ev) {
    ev.preventDefault();
    var keyInput = el('login-auth-key');
    var urlInput = el('login-control-url');
    var authKey = keyInput.value.trim();
    var controlURL = urlInput.value.trim();
    keyInput.value = ''; // Never keep auth key in DOM longer than needed.

    if (!authKey) {
      triggerInteractiveLogin(controlURL);
      return;
    }
    setBusy(true);
    var payload = { auth_key: authKey, control_url: controlURL };
    apiRequest('api/login', jsonOpts('POST', payload)).then(function (res) {
      showNotice(res.message || '已提交 Auth Key 登录', 'blue');
      state.formInitialized = false;
      return refreshStatus(true);
    }).catch(function (err) {
      showNotice('Auth Key 登录失败：' + (err && err.message ? err.message : String(err)), 'red');
    }).then(function () {
      setBusy(false);
    });
  }

  function onCopyAuthURL() {
    var url = state.status && state.status.auth_url;
    if (!url) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(url).then(function () {
        showNotice('已复制绑定链接', 'blue');
      }).catch(function () {
        showNotice('复制失败，请手动选中链接复制', 'amber');
      });
    } else {
      showNotice('当前浏览器不支持自动复制，请手动选中链接复制', 'amber');
    }
  }

  function onSaveSettings(ev) {
    ev.preventDefault();
    var extraRaw = el('opt-extra-routes').value.trim();
    var routes = [];
    if (extraRaw) {
      var parts = extraRaw.split(/[\s,;，；]+/);
      for (var i = 0; i < parts.length; i++) {
        if (parts[i]) routes.push(parts[i]);
      }
    }
    var payload = {
      hostname: el('opt-hostname').value.trim(),
      advertise_lan: el('opt-advertise-lan').checked,
      advertise_exit_node: el('opt-advertise-exit').checked,
      accept_routes: el('opt-accept-routes').checked,
      accept_dns: el('opt-accept-dns').checked,
      tun_mode: el('opt-tun-mode').value,
      control_url: el('opt-control-url').value.trim(),
      advertise_routes: routes
    };

    setBusy(true);
    apiRequest('api/settings', jsonOpts('PUT', payload)).then(function (res) {
      var lanCIDR = (state.status && state.status.lan_cidr) || '192.168.5.0/24';
      if (res.settings) {
        populateForm(res.settings, lanCIDR);
      }
      if (Array.isArray(res.effective_routes)) {
        el('effective-routes-text').textContent = '当前生效路由：' + (res.effective_routes.length ? res.effective_routes.join(', ') : '无');
      }
      if (res.pushed === false) {
        showNotice('设置已保存，但暂未推送到 tailscaled：' + (res.push_error || '请稍候自动同步'), 'amber');
      } else {
        showNotice('设置已保存并立即生效', 'blue');
      }
      return refreshStatus(true);
    }).catch(function (err) {
      showNotice('保存失败：' + (err && err.message ? err.message : String(err)), 'red');
    }).then(function () {
      setBusy(false);
    });
  }

  function refreshLogs() {
    apiRequest('api/logs').then(function (res) {
      el('logs-pre').textContent = (res && res.logs) ? res.logs : '暂无日志输出';
      syncHeight();
    }).catch(function (err) {
      el('logs-pre').textContent = '读取日志失败：' + (err && err.message ? err.message : String(err));
      syncHeight();
    });
  }

  function bindEvents() {
    el('btn-primary-action').addEventListener('click', onPrimaryAction);
    el('btn-logout').addEventListener('click', onLogout);
    el('btn-refresh').addEventListener('click', function () { refreshStatus(false); });
    el('btn-fetch-qr').addEventListener('click', function () {
      triggerInteractiveLogin(el('login-control-url').value.trim());
    });
    el('btn-copy-auth').addEventListener('click', onCopyAuthURL);
    el('authkey-form').addEventListener('submit', onAuthKeySubmit);
    el('settings-form').addEventListener('submit', onSaveSettings);
    el('btn-refresh-logs').addEventListener('click', refreshLogs);
    el('logs-details').addEventListener('toggle', function () {
      if (el('logs-details').open) refreshLogs();
      syncHeight();
    });
    el('advanced-login').addEventListener('toggle', syncHeight);
    el('health-ignored').addEventListener('toggle', syncHeight);
    document.addEventListener('visibilitychange', function () {
      if (document.hidden) {
        if (state.pollTimer) {
          clearTimeout(state.pollTimer);
          state.pollTimer = 0;
        }
      } else {
        refreshStatus(true);
      }
    });
  }

  bindEvents();
  refreshStatus(false);
})();
