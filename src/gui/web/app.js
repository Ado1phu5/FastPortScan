'use strict';

/* FPS (FastPortScan) 前端工作台（零框架、零 CDN、离线可用） */

const SERVICES = {
  21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 69: 'tftp', 80: 'http',
  110: 'pop3', 111: 'rpcbind', 123: 'ntp', 135: 'msrpc', 137: 'netbios', 139: 'netbios',
  143: 'imap', 161: 'snmp', 389: 'ldap', 443: 'https', 445: 'smb', 465: 'smtps',
  514: 'syslog', 587: 'smtp', 631: 'ipp', 636: 'ldaps', 873: 'rsync', 990: 'ftps',
  993: 'imaps', 995: 'pop3s', 1080: 'socks', 1433: 'mssql', 1521: 'oracle', 1723: 'pptp',
  1883: 'mqtt', 2049: 'nfs', 2375: 'docker', 2379: 'etcd', 3000: 'http-dev', 3306: 'mysql',
  3389: 'rdp', 5432: 'postgresql', 5672: 'amqp', 5900: 'vnc', 5985: 'winrm', 6379: 'redis',
  6443: 'kubernetes', 7001: 'weblogic', 8000: 'http-alt', 8008: 'http-alt', 8080: 'http-alt',
  8081: 'http-alt', 8443: 'https-alt', 8888: 'http-alt', 9000: 'http', 9090: 'http',
  9092: 'kafka', 9200: 'elasticsearch', 11211: 'memcached', 27017: 'mongodb', 51820: 'wireguard'
};

const UDP_COMMON_PORTS = '53,67,68,69,111,123,137,138,161,162,177,389,443,500,514,520,546,547,623,631,1194,1434,1701,1900,2049,3478,3702,4500,4789,5060,5351,5353,5355,5683,51820';
const PAGE_SIZE = 50;
const THEME_KEY = 'fps-theme';

const STATUS_TEXT = {
  queued: '排队中',
  running: '运行中',
  finished: '已完成',
  failed: '失败',
  cancelled: '已取消'
};

const PHASE_TEXT = {
  resolving: '解析目标',
  scanning: '端口扫描',
  scripts: '脚本探测',
  done: '扫描完成'
};

const $ = (id) => document.getElementById(id);

const state = {
  meta: null,
  theme: 'dark',
  runs: [],
  runsTotal: 0,
  filter: 'all',
  query: '',
  runsSeq: 0,
  stats: { total: 0, starred: 0, running: 0, queued: 0, disk_bytes: 0, max_unstarred: 0, data_dir: '' },
  selectedId: null,
  detail: null,
  includeClosed: false,
  hostsMap: new Map(),
  logs: [],
  renderedLogCount: 0,
  hostViews: new Map(),
  hostFilterKey: '',
  source: null,
  lastStreamErrorAt: 0,
  detailToken: 0,
  titleManual: false,
  submitting: false,
  activeResultTab: 'results',
  diffCandidatesLoaded: false,
  diffData: null,
  diffCache: new Map(),
  diffSeq: 0,
  loadingClosed: false,
  polling: false,
  authLocked: false,
  authEnabled: false,
  themeReady: false,
  inited: false,
  pwForced: false,
  updateTimerScheduled: false,
  updateCmdPlatform: /Windows/i.test(navigator.userAgent || '') ? 'windows' : 'linux',
  loginSubmitting: false
};

const runCardNodes = new Map();

/* ---------- 通用工具 ---------- */

function service(port) {
  return SERVICES[Number(port)] || '';
}

function text(id) {
  const el = $(id);
  return el ? el.value : '';
}

function bool(id) {
  const el = $(id);
  return !!(el && el.checked);
}

function intDefault(id, fallback) {
  const n = parseInt(text(id), 10);
  return Number.isFinite(n) ? n : fallback;
}

function intOrNull(id) {
  const raw = text(id).trim();
  if (!raw) return null;
  const n = parseInt(raw, 10);
  return Number.isFinite(n) ? n : null;
}

function radioValue(name, fallback) {
  const el = document.querySelector('input[name="' + name + '"]:checked');
  return el ? el.value : fallback;
}

function setRadio(name, value) {
  if (!value) return;
  const el = document.querySelector('input[name="' + name + '"][value="' + CSS.escape(value) + '"]');
  if (el && !el.disabled) el.checked = true;
}

function splitTargets(value) {
  return String(value || '').split(/[,\r\n]+/).map((s) => s.trim()).filter(Boolean);
}

function escapeCsvCell(value) {
  return '"' + String(value == null ? '' : value).replace(/"/g, '""') + '"';
}

function iconUse(id) {
  return '<svg class="icon" aria-hidden="true"><use href="#' + id + '"></use></svg>';
}

async function api(path, options) {
  const opts = Object.assign({}, options || {});
  if (opts.body && typeof opts.body !== 'string') {
    opts.headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
    opts.body = JSON.stringify(opts.body);
  }
  const response = await fetch(path, opts);
  let body = null;
  try {
    body = await response.json();
  } catch (err) {
    body = null;
  }
  if (!response.ok) {
    if (response.status === 401 && !path.startsWith('/api/auth/')) {
      handleSessionExpired();
    }
    const error = new Error((body && body.error) || ('请求失败 (' + response.status + ')'));
    error.status = response.status;
    error.data = body;
    throw error;
  }
  return body;
}

function toast(message, kind) {
  const wrap = $('toasts');
  const node = document.createElement('div');
  node.className = 'toast' + (kind ? ' ' + kind : '');
  node.textContent = String(message || '');
  wrap.appendChild(node);
  while (wrap.children.length > 5) wrap.firstElementChild.remove();
  setTimeout(() => {
    node.style.opacity = '0';
    node.style.transition = 'opacity 0.2s';
    setTimeout(() => node.remove(), 220);
  }, 4500);
}

function formatDuration(ms) {
  if (ms == null || Number.isNaN(Number(ms))) return '—';
  const value = Math.max(0, Number(ms));
  if (value < 1000) return Math.round(value) + ' ms';
  if (value < 60000) return (value / 1000).toFixed(1) + ' s';
  const mins = Math.floor(value / 60000);
  const secs = Math.round((value % 60000) / 1000);
  return mins + 'm ' + secs + 's';
}

function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
  return (n / 1073741824).toFixed(2) + ' GB';
}

function formatClock(ms) {
  if (!ms) return '--:--:--';
  try {
    return new Date(ms).toLocaleTimeString('zh-CN', { hour12: false });
  } catch (err) {
    return '--:--:--';
  }
}

function formatDateTime(ms) {
  if (!ms) return '';
  const d = new Date(ms);
  const pad = (n) => String(n).padStart(2, '0');
  return pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
}

function relativeTime(ms) {
  if (!ms) return '';
  const now = Date.now();
  const diff = Math.max(0, now - ms);
  if (diff < 45000) return '刚刚';
  if (diff < 3600000) return Math.max(1, Math.floor(diff / 60000)) + ' 分钟前';
  const d = new Date(ms);
  const today = new Date(now);
  const startToday = new Date(today.getFullYear(), today.getMonth(), today.getDate()).getTime();
  const dayMs = 86400000;
  if (ms >= startToday) return Math.max(1, Math.floor(diff / 3600000)) + ' 小时前';
  if (ms >= startToday - dayMs) return '昨天 ' + formatDateTime(ms).split(' ')[1];
  return formatDateTime(ms);
}

function hostPort(ip, port) {
  const host = String(ip).includes(':') && !String(ip).startsWith('[') ? '[' + ip + ']' : ip;
  return host + ':' + port;
}

function shortId(id) {
  return String(id || '').slice(0, 8);
}

function safeFileName(value) {
  return String(value || 'scan').replace(/[\\/:*?"<>|\s]+/g, '-').slice(0, 40) || 'scan';
}

function downloadBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

async function copyText(value, label) {
  const textValue = String(value || '');
  if (!textValue) {
    toast('没有可复制的内容。', 'warning');
    return;
  }
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(textValue);
      toast(label + '已复制。', 'success');
      return;
    }
  } catch (err) {
    // 回退到 execCommand
  }
  const ta = document.createElement('textarea');
  ta.value = textValue;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch (err) {
    ok = false;
  }
  ta.remove();
  toast(ok ? label + '已复制。' : '复制失败，请手动复制。', ok ? 'success' : 'error');
}

/* ---------- 主题 ---------- */

function applyTheme(theme) {
  state.theme = theme === 'light' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', state.theme);
  const use = $('theme-icon').querySelector('use');
  if (use) use.setAttribute('href', state.theme === 'dark' ? '#i-sun' : '#i-moon');
  $('theme-toggle').setAttribute('aria-label', state.theme === 'dark' ? '切换到浅色主题' : '切换到深色主题');
}

function setupTheme() {
  let saved = 'dark';
  try {
    saved = localStorage.getItem(THEME_KEY) || localStorage.getItem('netwarden-theme') || 'dark';
  } catch (err) {
    saved = 'dark';
  }
  applyTheme(saved);
  if (state.themeReady) return;
  state.themeReady = true;
  $('theme-toggle').addEventListener('click', () => {
    const next = state.theme === 'dark' ? 'light' : 'dark';
    applyTheme(next);
    try { localStorage.setItem(THEME_KEY, next); } catch (err) { /* ignore */ }
  });
}

/* ---------- 布局与面板折叠 ---------- */

function setFormCollapsed(collapsed) {
  $('workspace').classList.toggle('form-collapsed', !!collapsed);
  $('form-collapse').title = collapsed ? '展开新建任务面板' : '收起新建任务面板';
}

function setRecordsCollapsed(collapsed) {
  $('workspace').classList.toggle('records-collapsed', !!collapsed);
}

function setMobileTab(tab) {
  $('workspace').dataset.mobileTab = tab;
  document.querySelectorAll('.mobile-tab').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.mobileTab === tab);
  });
}

function setupLayoutControls() {
  $('form-collapse').addEventListener('click', () => {
    setFormCollapsed(!$('workspace').classList.contains('form-collapsed'));
  });
  $('form-expand').addEventListener('click', () => setFormCollapsed(false));
  $('records-collapse').addEventListener('click', () => setRecordsCollapsed(true));
  $('records-expand').addEventListener('click', () => setRecordsCollapsed(false));

  document.querySelectorAll('.mobile-tab').forEach((btn) => {
    btn.addEventListener('click', () => setMobileTab(btn.dataset.mobileTab));
  });

  $('empty-new-scan').addEventListener('click', () => {
    setFormCollapsed(false);
    if (window.innerWidth < 900) setMobileTab('scan');
    $('targets').focus();
  });

  // 窄屏手风琴：同时只展开一个表单分组
  document.querySelectorAll('.form-group').forEach((group) => {
    group.addEventListener('toggle', () => {
      if (state.suspendAccordion || !group.open || window.innerWidth >= 900) return;
      document.querySelectorAll('.form-group').forEach((other) => {
        if (other !== group && other.open) other.open = false;
      });
    });
  });
}

/* ---------- 智能任务名称 ---------- */

function computeDefaultTitle() {
  const list = splitTargets(text('targets'));
  const first = list[0] || '';
  const count = list.length;
  const rawPorts = text('ports').trim();
  let portLabel = '全端口';
  if (rawPorts && rawPorts !== '1-65535') {
    portLabel = rawPorts.length > 18 ? '自定义端口' : rawPorts;
  }
  const base = count > 1
    ? first + ' 等' + count + '个 · ' + portLabel
    : (first || '未命名扫描') + ' · ' + portLabel;
  return Array.from(base).slice(0, 80).join('');
}

function updateTitleBadge() {
  const badge = $('title-auto-badge');
  badge.textContent = state.titleManual ? '手动命名' : '智能命名';
  badge.classList.toggle('manual', state.titleManual);
}

function clearTitleError() {
  $('task-title').classList.remove('invalid');
  $('task-title').removeAttribute('aria-invalid');
  $('title-error').hidden = true;
}

function showTitleError(message) {
  const box = $('title-error');
  box.querySelector('span').textContent = message || '请填写任务名称';
  $('task-title').classList.add('invalid');
  $('task-title').setAttribute('aria-invalid', 'true');
  box.hidden = false;
}

function syncAutoTitle() {
  if (!state.titleManual) {
    $('task-title').value = computeDefaultTitle();
    clearTitleError();
  }
  updateTitleBadge();
}

/* ---------- 表单采集与联动 ---------- */

function collectRequest() {
  return {
    targets: text('targets'),
    ports: text('ports').trim() || null,
    exclude_ports: text('exclude-ports').trim() || null,
    batch_size: intDefault('batch-size', 4500),
    timeout_ms: intDefault('timeout-ms', 1500),
    tries: intDefault('tries', 1),
    ulimit: intOrNull('ulimit'),
    scan_order: radioValue('scan_order', 'serial'),
    scan_type: radioValue('scan_type', 'connect'),
    ip_family: radioValue('ip_family', 'ipv4'),
    udp: bool('udp'),
    udp_ports: bool('udp') ? (text('udp-ports').trim() || null) : null,
    top: false,
    closed: bool('closed'),
    adaptive: bool('adaptive'),
    interval_ms: intDefault('interval-ms', 0),
    stop_after: intOrNull('stop-after'),
    host_group: intOrNull('host-group'),
    resolver: text('resolver').trim() || null,
    exclude_addresses: text('exclude-addresses').trim() || null,
    proxy: text('proxy').trim() || null,
    scripts: text('scripts') || 'none',
    scripts_config: text('scripts-config').trim() || null,
    scripts_parallel: intDefault('scripts-parallel', 4),
    scripts_timeout: intDefault('scripts-timeout', 0),
    nse: text('nse').trim() || null,
    nse_args: text('nse-args').trim() || null,
    nse_path: text('nse-path').trim() || null
  };
}

function applyProxyState() {
  const enabled = !!text('proxy').trim();
  const udp = $('udp');
  const syn = document.querySelector('input[name="scan_type"][value="syn"]');
  const connect = document.querySelector('input[name="scan_type"][value="connect"]');
  udp.disabled = enabled;
  if (syn) syn.disabled = enabled;
  if (enabled) {
    if (udp.checked) udp.checked = false;
    if (syn && syn.checked && connect) connect.checked = true;
  }
  $('proxy-hint').hidden = !enabled;
  syncSubPanels();
}

function syncSubPanels() {
  $('udp-ports-wrap').hidden = !bool('udp');
  const scriptsMode = text('scripts') || 'none';
  $('scripts-config-wrap').hidden = scriptsMode !== 'custom';
  $('scripts-fields').hidden = scriptsMode === 'none';
  $('scripts-off-hint').hidden = scriptsMode !== 'none';
  $('custom-speed-fields').hidden = !bool('custom-speed');
  syncIpFamilyUi();
  updateFormSummaries();
}

const DEFAULT_TARGETS_PLACEHOLDER = 'IP、CIDR 或主机名，逗号或换行分隔\n例如：192.168.1.0/24, 10.0.0.8';
const IPV6_TARGETS_PLACEHOLDER = 'IPv6 地址、CIDR（/112～/128）或域名，逗号或换行分隔\n例如：::1, 2001:db8::1, [2001:db8::2], 2001:db8::/120';
const DEFAULT_TARGETS_HINT = '支持直接拖拽 .txt / .csv 目标文件到文本框';
const IPV6_TARGETS_HINT = 'IPv6 模式：支持裸写或 [方括号] 地址；可用下方按钮一键填入本机回环 ::1 自测。';

function targetLooksIpv6(token) {
  const t = String(token || '').trim();
  if (!t) return false;
  const inner = t.startsWith('[') ? t.slice(1, t.indexOf(']') > 0 ? t.indexOf(']') : undefined) : t.split('/')[0];
  return inner.includes(':');
}

function targetLooksIpv4(token) {
  const t = String(token || '').trim();
  if (!t || t.includes(':')) return false;
  const base = t.split('/')[0];
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(base);
}

function syncFamilyMismatchBar() {
  const box = $('target-family-error');
  const v6 = radioValue('ip_family', 'ipv4') === 'ipv6';
  const tokens = splitTargets(text('targets'));
  const otherFamilyTokens = tokens.filter((t) => (v6 ? targetLooksIpv4(t) : targetLooksIpv6(t)));
  if (otherFamilyTokens.length) {
    $('target-family-error-text').textContent = v6
      ? '包含 IPv4 目标（如 ' + otherFamilyTokens[0] + '），IPv6 模式仅扫描 IPv6 目标'
      : '检测到 IPv6 目标（如 ' + otherFamilyTokens[0] + '），当前为 IPv4 模式';
    const btn = $('target-family-switch-btn');
    btn.hidden = false;
    btn.textContent = v6 ? '切换为 IPv4' : '切换为 IPv6';
    btn.dataset.switchTo = v6 ? 'ipv4' : 'ipv6';
    box.hidden = false;
  } else {
    box.hidden = true;
  }
}

function showTargetFamilyError(message, switchTo) {
  $('target-family-error-text').textContent = message;
  const btn = $('target-family-switch-btn');
  if (switchTo) {
    btn.hidden = false;
    btn.textContent = switchTo === 'ipv6' ? '切换为 IPv6 并继续' : '切换为 IPv4 并继续';
    btn.dataset.switchTo = switchTo;
  } else {
    btn.hidden = true;
  }
  $('target-family-error').hidden = false;
}

function syncIpFamilyUi() {
  const v6 = radioValue('ip_family', 'ipv4') === 'ipv6';
  $('targets').placeholder = v6 ? IPV6_TARGETS_PLACEHOLDER : DEFAULT_TARGETS_PLACEHOLDER;
  $('targets-hint').textContent = v6 ? IPV6_TARGETS_HINT : DEFAULT_TARGETS_HINT;
  $('ipv6-tools').hidden = !v6;
  $('ipv6-unavailable-hint').hidden = !(v6 && state.meta && state.meta.ipv6_available === false);
  syncFamilyMismatchBar();
}

function revealFormControl(el) {
  if (!el) return;
  const group = el.closest('details.form-group');
  if (group) group.open = true;
  if (el.closest('#custom-speed-fields')) $('custom-speed').checked = true;
  syncSubPanels();
  el.scrollIntoView({ block: 'center', behavior: 'smooth' });
  el.focus({ preventScroll: true });
}

function fillFormFromDetail(detail) {
  const params = detail.params || {};
  const setVal = (id, val) => {
    if (val !== undefined) $(id).value = val == null ? '' : String(val);
  };
  setVal('targets', params.targets);
  setVal('ports', params.ports);
  setVal('exclude-ports', params.exclude_ports);
  setVal('udp-ports', params.udp_ports);
  setVal('batch-size', params.batch_size != null ? params.batch_size : 4500);
  setVal('timeout-ms', params.timeout_ms != null ? params.timeout_ms : 1500);
  setVal('tries', params.tries != null ? params.tries : 1);
  setVal('interval-ms', params.interval_ms != null ? params.interval_ms : 0);
  $('udp').checked = !!params.udp;
  $('closed').checked = !!params.closed;
  $('adaptive').checked = !!params.adaptive;
  setRadio('scan_order', params.scan_order || 'serial');
  setRadio('scan_type', params.scan_type || 'connect');
  setRadio('ip_family', params.ip_family === 'ipv6' ? 'ipv6' : 'ipv4');
  syncIpFamilyUi();
  const scriptsVal = ['none', 'default', 'custom'].includes(params.scripts) ? params.scripts : 'none';
  $('scripts').value = scriptsVal;
  setVal('scripts-config', params.scripts_config);
  setVal('nse', params.nse);
  setVal('scripts-parallel', params.scripts_parallel != null ? params.scripts_parallel : 4);
  setVal('scripts-timeout', params.scripts_timeout != null ? params.scripts_timeout : 0);
  setVal('nse-args', params.nse_args);
  setVal('ulimit', params.ulimit);
  setVal('stop-after', params.stop_after);
  setVal('host-group', params.host_group);
  setVal('resolver', params.resolver);
  setVal('exclude-addresses', params.exclude_addresses);
  setVal('proxy', params.proxy);
  setVal('nse-path', params.nse_path);

  applyProxyState();
  $('custom-speed').checked = !!params.udp || !!params.exclude_ports || !!params.adaptive || !!params.closed
    || intDefault('interval-ms', 0) !== 0 || intDefault('tries', 1) !== 1 || !matchPresetKey();
  $('group-speed').open = $('custom-speed').checked;
  $('group-scripts').open = scriptsVal !== 'none';
  $('group-adv').open = !!params.proxy;
  syncSubPanels();

  const title = params.title || detail.title || computeDefaultTitle();
  $('task-title').value = String(title).slice(0, 80);
  state.titleManual = true;
  clearTitleError();
  updateTitleBadge();

  setFormCollapsed(false);
  if (window.innerWidth < 900) setMobileTab('scan');
  const targets = $('targets');
  targets.scrollIntoView({ block: 'center', behavior: 'smooth' });
  targets.focus({ preventScroll: true });
  toast('已载入参数，可修改后点击「开始扫描」。', 'success');
}

function readTargetFile(file) {
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    const existing = text('targets').trim();
    const incoming = String(reader.result || '').trim();
    if (!incoming) return;
    $('targets').value = existing ? existing + '\n' + incoming : incoming;
    $('targets-hint').textContent = '已读取文件：' + file.name;
    syncAutoTitle();
  };
  reader.onerror = () => toast('读取文件失败。', 'error');
  reader.readAsText(file);
}

async function testProxy() {
  const result = $('proxy-test-result');
  const url = text('proxy').trim();
  if (!url) {
    result.className = 'proxy-result error';
    result.textContent = '请先填写代理地址';
    $('proxy').focus();
    return;
  }
  if (!/^socks5:\/\//i.test(url)) {
    result.className = 'proxy-result error';
    result.textContent = '仅支持 socks5:// 开头的地址';
    $('proxy').focus();
    return;
  }
  result.className = 'proxy-result';
  result.textContent = '正在测试…';
  $('test-proxy').disabled = true;
  try {
    const res = await api('/api/proxy/test', {
      method: 'POST',
      body: { url, timeout_ms: 3000 }
    });
    result.className = 'proxy-result ' + (res.ok ? 'ok' : 'error');
    result.textContent = res.message || (res.ok ? '连接成功' : '连接失败');
  } catch (err) {
    result.className = 'proxy-result error';
    result.textContent = err.message;
  } finally {
    $('test-proxy').disabled = false;
  }
}

async function startScan() {
  if (state.submitting) return;

  const titleVal = text('task-title').trim();
  if (!titleVal) {
    showTitleError('请填写任务名称');
    toast('请填写任务名称。', 'error');
    setFormCollapsed(false);
    if (window.innerWidth < 900) setMobileTab('scan');
    $('task-title').focus();
    return;
  }
  if (Array.from(titleVal).length > 80 || titleVal.length > 80) {
    showTitleError('任务名称不能超过 80 个字');
    toast('任务名称不能超过 80 个字。', 'error');
    $('task-title').focus();
    return;
  }
  clearTitleError();

  const request = collectRequest();
  if (!splitTargets(request.targets).length) {
    toast('请填写至少一个扫描目标（IP、CIDR 或主机名）。', 'error');
    if (window.innerWidth < 900) setMobileTab('scan');
    $('targets').focus();
    return;
  }
  if (request.udp && !request.udp_ports) {
    toast('开启 UDP 扫描时必须填写 UDP 端口列表。', 'error');
    if (window.innerWidth < 900) setMobileTab('scan');
    revealFormControl($('udp-ports'));
    return;
  }
  const wantV6 = request.ip_family === 'ipv6';
  const mismatched = splitTargets(request.targets).filter((t) => (wantV6 ? targetLooksIpv4(t) : targetLooksIpv6(t)));
  if (mismatched.length) {
    const msg = wantV6
      ? '目标「' + mismatched[0] + '」是 IPv4 地址，当前为 IPv6 模式'
      : '目标「' + mismatched[0] + '」是 IPv6 地址，当前为 IPv4 模式';
    showTargetFamilyError(msg, wantV6 ? 'ipv4' : 'ipv6');
    toast(msg, 'error');
    $('targets').focus();
    return;
  }
  $('target-family-error').hidden = true;
  if (request.proxy && !/^socks5:\/\//i.test(request.proxy)) {
    toast('代理地址必须以 socks5:// 开头。', 'error');
    if (window.innerWidth < 900) setMobileTab('scan');
    revealFormControl($('proxy'));
    return;
  }

  state.submitting = true;
  $('scan-button').disabled = true;
  $('scan-button-label').textContent = '提交中…';

  try {
    const created = await api('/api/scans', {
      method: 'POST',
      body: Object.assign({}, request, { title: titleVal })
    });
    state.titleManual = false;
    syncAutoTitle();
    toast('扫描任务已创建：' + (created.title || titleVal), 'success');
    setFilter('all', { silentSwitch: true });
    state.filter = 'all';
    syncFilterTabs();
    await Promise.all([fetchRuns({ mode: 'reset' }), fetchStats()]);
    await selectRun(created.id);
    if (window.innerWidth < 900) {
      setMobileTab('results');
    } else if (window.innerWidth < 1360) {
      setFormCollapsed(true);
    }
  } catch (err) {
    const msg = err.message || '创建扫描失败';
    if (msg.includes('IPv4') || msg.includes('IPv6')) {
      const switchTo = msg.includes('切换到 IPv6') ? 'ipv6' : (msg.includes('切换回 IPv4') ? 'ipv4' : null);
      showTargetFamilyError(msg, switchTo);
    }
    toast(msg, 'error');
  } finally {
    state.submitting = false;
    $('scan-button').disabled = false;
    $('scan-button-label').textContent = '开始扫描';
  }
}

function setupForm() {
  $('task-title').addEventListener('input', () => {
    state.titleManual = true;
    updateTitleBadge();
    if (text('task-title').trim()) clearTitleError();
  });

  $('targets').addEventListener('input', () => {
    syncAutoTitle();
    syncFamilyMismatchBar();
  });
  document.querySelectorAll('input[name="ip_family"]').forEach((r) => {
    r.addEventListener('change', () => {
      syncIpFamilyUi();
      syncAutoTitle();
    });
  });
  $('fill-ipv6-loopback').addEventListener('click', () => {
    setRadio('ip_family', 'ipv6');
    const current = text('targets').trim();
    if (!current || targetLooksIpv4(current)) {
      $('targets').value = '::1';
    } else if (!splitTargets(current).some((t) => t.replace(/[\[\]]/g, '') === '::1')) {
      $('targets').value = current.replace(/[,\s]+$/, '') + ', ::1';
    }
    syncIpFamilyUi();
    syncAutoTitle();
  });
  $('target-family-switch-btn').addEventListener('click', () => {
    const targetFamily = $('target-family-switch-btn').dataset.switchTo || 'ipv6';
    setRadio('ip_family', targetFamily);
    $('target-family-error').hidden = true;
    syncIpFamilyUi();
    syncAutoTitle();
  });
  $('ports').addEventListener('input', syncAutoTitle);

  document.querySelectorAll('[data-ports]').forEach((chip) => {
    chip.addEventListener('click', () => {
      const targetId = chip.dataset.targetInput || 'ports';
      $(targetId).value = chip.dataset.ports || '';
      syncAutoTitle();
    });
  });

  $('udp').addEventListener('change', () => {
    if (bool('udp') && !text('udp-ports').trim()) {
      $('udp-ports').value = UDP_COMMON_PORTS;
    }
    syncSubPanels();
  });
  $('scripts').addEventListener('change', syncSubPanels);
  $('custom-speed').addEventListener('change', syncSubPanels);
  $('proxy').addEventListener('input', () => { applyProxyState(); updateFormSummaries(); });
  $('test-proxy').addEventListener('click', testProxy);

  $('choose-target-file').addEventListener('click', () => $('target-file').click());
  $('target-file').addEventListener('change', (e) => {
    readTargetFile(e.target.files && e.target.files[0]);
    e.target.value = '';
  });
  const targets = $('targets');
  targets.addEventListener('dragover', (e) => {
    e.preventDefault();
    targets.classList.add('drag-over');
  });
  targets.addEventListener('dragleave', () => targets.classList.remove('drag-over'));
  targets.addEventListener('drop', (e) => {
    e.preventDefault();
    targets.classList.remove('drag-over');
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
      readTargetFile(e.dataTransfer.files[0]);
    }
  });

  $('scan-form').addEventListener('submit', (e) => {
    e.preventDefault();
    startScan();
  });
  $('scan-form').addEventListener('input', updateFormSummaries);
  $('scan-form').addEventListener('change', updateFormSummaries);
  document.querySelectorAll('input[name="scan_type"]').forEach((r) => {
    r.addEventListener('change', () => {
      if (r.checked && r.value === 'syn' && state.meta && !state.meta.syn_available) {
        toast('当前环境不支持 SYN 半开扫描（需 root / CAP_NET_RAW），实际将回退为 Connect。', 'warning');
      }
    });
  });

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      if ($('cleanup-dialog').open) return;
      e.preventDefault();
      startScan();
    }
  });

  let narrowMode = window.innerWidth < 900;
  const applyMobileDefaultGroups = () => {
    state.suspendAccordion = true;
    document.querySelectorAll('.form-group').forEach((group, idx) => {
      group.open = idx === 0;
    });
    setTimeout(() => { state.suspendAccordion = false; }, 0);
  };
  if (narrowMode) applyMobileDefaultGroups();

  window.addEventListener('resize', () => {
    const nowNarrow = window.innerWidth < 900;
    if (nowNarrow && !narrowMode) applyMobileDefaultGroups();
    narrowMode = nowNarrow;
  });
  syncAutoTitle();
}

/* ---------- 后端元信息与统计 ---------- */

async function loadMeta() {
  try {
    const meta = await api('/api/meta');
    state.meta = meta;
    const synOk = !!meta.syn_available;
    const badge = $('syn-badge');
    badge.className = 'syn-badge ' + (synOk ? 'ok' : 'no');
    badge.hidden = synOk;
    badge.textContent = 'SYN 不可用';
    badge.title = '当前环境缺少 root / CAP_NET_RAW 权限，SYN 不可用，建议使用 TCP Connect';
    $('syn-hint').hidden = synOk;
    syncIpFamilyUi();

    const d = meta.defaults || {};
    if (d.batch_size != null) $('batch-size').value = d.batch_size;
    if (d.timeout_ms != null) $('timeout-ms').value = d.timeout_ms;
    if (d.tries != null) $('tries').value = d.tries;
    if (d.scripts != null) $('scripts').value = d.scripts;
    if (d.scripts_parallel != null) $('scripts-parallel').value = d.scripts_parallel;
    if (d.scripts_timeout != null) $('scripts-timeout').value = d.scripts_timeout;
    if (d.scan_order) setRadio('scan_order', d.scan_order);
    if (d.scan_type) setRadio('scan_type', d.scan_type);
    syncSubPanels();
    syncAutoTitle();

    $('conn-pill').classList.add('online');
    $('conn-pill').classList.remove('error');
    $('conn-pill').hidden = true;
    $('conn-text').textContent = '在线';
  } catch (err) {
    $('conn-pill').classList.remove('online');
    $('conn-pill').classList.add('error');
    $('conn-pill').hidden = false;
    $('conn-text').textContent = '连接断开';
    toast('无法连接后端服务：' + err.message, 'error');
  }
}

async function fetchStats() {
  try {
    const stats = await api('/api/runs/stats');
    state.stats = stats;
    $('conn-pill').classList.remove('error');
    $('conn-pill').hidden = true;
    $('queue-running').textContent = stats.running || 0;
    $('queue-queued').textContent = stats.queued || 0;
    const activeCount = (stats.running || 0) + (stats.queued || 0);
    const badge = $('mobile-record-badge');
    badge.textContent = activeCount > 99 ? '99+' : String(activeCount);
    badge.hidden = activeCount === 0;
    renderCleanupStats();
  } catch (err) {
    // 静默重试，但在顶栏显示连接断开警示
    $('conn-pill').classList.remove('online');
    $('conn-pill').classList.add('error');
    $('conn-pill').hidden = false;
    $('conn-text').textContent = '连接断开';
  }
}

function renderCleanupStats() {
  $('cleanup-total').textContent = state.stats.total || 0;
  $('cleanup-max').textContent = state.stats.max_unstarred != null ? state.stats.max_unstarred : '—';
  $('cleanup-disk').textContent = formatBytes(state.stats.disk_bytes);
  $('cleanup-dir').textContent = state.stats.data_dir ? '存储目录：' + state.stats.data_dir : '';
}

/* ---------- 左栏：记录列表 ---------- */

function buildRunsUrl(limit, offset) {
  const params = new URLSearchParams();
  params.set('limit', String(limit));
  if (offset > 0) params.set('offset', String(offset));
  if (state.query) params.set('q', state.query);
  if (state.filter === 'starred') params.set('starred', 'true');
  if (state.filter === 'active') params.set('status', 'queued,running');
  return '/api/runs?' + params.toString();
}

function syncFilterTabs() {
  document.querySelectorAll('.filter-tab').forEach((btn) => {
    const active = btn.dataset.filter === state.filter;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
  });
}

function setFilter(filter, opts) {
  if (state.filter !== filter) {
    state.filter = filter;
    syncFilterTabs();
    if (!opts || !opts.silentSwitch) fetchRuns({ mode: 'reset' });
  } else {
    syncFilterTabs();
  }
}

async function fetchRuns(opts) {
  const options = opts || {};
  const mode = options.mode || (options.silent ? 'silent' : 'reset');
  const seq = ++state.runsSeq;
  let limit = PAGE_SIZE;
  let offset = 0;
  if (mode === 'more') {
    limit = PAGE_SIZE;
    offset = state.runs.length;
  } else if (mode === 'silent') {
    limit = Math.max(PAGE_SIZE, state.runs.length);
    offset = 0;
  }
  try {
    const data = await api(buildRunsUrl(limit, offset));
    if (seq !== state.runsSeq) return;
    if (options.filterKey && options.filterKey !== currentFilterKey()) return;
    const items = data.items || [];
    state.runsTotal = data.total != null ? data.total : items.length;
    if (mode === 'more') {
      const seen = new Set(state.runs.map((r) => r.id));
      for (const item of items) {
        if (!seen.has(item.id)) state.runs.push(item);
      }
    } else {
      state.runs = items;
    }
    renderRunsList();
  } catch (err) {
    if (mode !== 'silent') toast('加载扫描记录失败：' + err.message, 'error');
  }
}

function currentFilterKey() {
  return state.filter + '|' + state.query;
}

function updateRunCard(card, run) {
  if (!card || !run) return;
  card.dataset.id = run.id;
  card.classList.toggle('selected', run.id === state.selectedId);

  const dot = card.querySelector('.status-dot-badge');
  dot.className = 'status-dot-badge ' + (run.status || 'queued');

  const titleEl = card.querySelector('.run-card-title');
  if (titleEl.textContent !== (run.title || '未命名任务')) {
    titleEl.textContent = run.title || '未命名任务';
  }
  titleEl.title = run.title || '';

  const starBtn = card.querySelector('.run-star');
  starBtn.classList.toggle('active', !!run.starred);
  starBtn.title = run.starred ? '取消星标' : '添加星标';
  starBtn.setAttribute('aria-label', run.starred ? '取消星标' : '添加星标');
  starBtn.setAttribute('aria-pressed', run.starred ? 'true' : 'false');

  card.querySelector('.run-targets').textContent = run.targets_label || (run.targets || []).join(', ') || run.ports_label || '—';

  const openCount = card.querySelector('.run-open-count');
  const openVal = run.open_ports_total || 0;
  openCount.textContent = openVal + ' 开放';
  openCount.classList.toggle('positive', openVal > 0);

  const statusLabel = card.querySelector('.run-status-label');
  statusLabel.className = 'run-status-label ' + (run.status || 'queued');
  statusLabel.textContent = STATUS_TEXT[run.status] || run.status || '';

  card.querySelector('.run-time').textContent = relativeTime(run.created_at);

  const preview = card.querySelector('.preview-ports');
  const allPreview = run.preview_ports || [];
  const ports = allPreview.slice(0, 5);
  const restCount = Math.max(0, (run.open_ports_total || 0) - ports.length);
  preview.hidden = ports.length === 0 && !(run.open_ports_total > 0);
  const key = JSON.stringify(ports) + '|' + restCount + '|' + (run.open_ports_total || 0);
  if (preview.dataset.key !== key) {
    preview.dataset.key = key;
    preview.textContent = '';
    for (const p of ports) {
      const chip = document.createElement('span');
      chip.className = 'mini-port' + (p.protocol === 'udp' ? ' udp' : '');
      chip.textContent = p.port + (p.protocol === 'udp' ? '/u' : '');
      preview.appendChild(chip);
    }
    if (restCount > 0) {
      const more = document.createElement('span');
      more.className = 'mini-port more';
      more.textContent = '+' + restCount;
      more.title = '共 ' + (run.open_ports_total || 0) + ' 个开放端口实例，点击查看右侧完整结果';
      preview.appendChild(more);
    }
  }

  const barWrap = card.querySelector('.mini-progress');
  const isActive = run.status === 'queued' || run.status === 'running';
  barWrap.hidden = !isActive;
  if (isActive) {
    let pct = 4;
    if (run.ports_total > 0) pct = Math.round(((run.ports_scanned || 0) / run.ports_total) * 100);
    else if (run.hosts_total > 0) pct = Math.round(((run.hosts_done || 0) / run.hosts_total) * 100);
    card.querySelector('.mini-progress-fill').style.width = Math.max(3, Math.min(100, pct)) + '%';
  }
}

function createRunCard(run) {
  const card = document.createElement('article');
  card.className = 'run-card';
  card.tabIndex = 0;

  const top = document.createElement('div');
  top.className = 'run-card-top';
  const dot = document.createElement('span');
  dot.className = 'status-dot-badge';
  const titleEl = document.createElement('div');
  titleEl.className = 'run-card-title';

  const actions = document.createElement('div');
  actions.className = 'run-card-actions';
  const starBtn = document.createElement('button');
  starBtn.type = 'button';
  starBtn.className = 'icon-btn run-star';
  starBtn.innerHTML = iconUse('i-star');
  starBtn.setAttribute('aria-label', '切换星标');
  starBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    toggleRunStar(run.id);
  });

  const delBtn = document.createElement('button');
  delBtn.type = 'button';
  delBtn.className = 'icon-btn run-card-delete';
  delBtn.innerHTML = iconUse('i-trash');
  delBtn.title = '删除记录';
  delBtn.setAttribute('aria-label', '删除该扫描记录');
  delBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    deleteRunById(run.id);
  });

  actions.appendChild(starBtn);
  actions.appendChild(delBtn);
  top.appendChild(dot);
  top.appendChild(titleEl);
  top.appendChild(actions);

  const targetLine = document.createElement('div');
  targetLine.className = 'run-targets';

  const metaRow = document.createElement('div');
  metaRow.className = 'run-meta-row';
  const leftGroup = document.createElement('span');
  const openCount = document.createElement('span');
  openCount.className = 'run-open-count';
  const sep = document.createTextNode(' · ');
  const statusLabel = document.createElement('span');
  statusLabel.className = 'run-status-label';
  leftGroup.appendChild(openCount);
  leftGroup.appendChild(sep);
  leftGroup.appendChild(statusLabel);
  const timeEl = document.createElement('span');
  timeEl.className = 'run-time';
  metaRow.appendChild(leftGroup);
  metaRow.appendChild(timeEl);

  const preview = document.createElement('div');
  preview.className = 'preview-ports';

  const bar = document.createElement('div');
  bar.className = 'mini-progress';
  const fill = document.createElement('div');
  fill.className = 'mini-progress-fill';
  bar.appendChild(fill);

  card.appendChild(top);
  card.appendChild(targetLine);
  card.appendChild(metaRow);
  card.appendChild(preview);
  card.appendChild(bar);

  card.addEventListener('click', () => selectRun(run.id));
  card.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target === card) selectRun(run.id);
  });

  updateRunCard(card, run);
  return card;
}

function renderRunsList() {
  const listEl = $('runs-list');
  const scroller = $('runs-scroll');
  const savedTop = scroller.scrollTop;
  const seen = new Set();

  let cursor = null;
  for (const run of state.runs) {
    seen.add(run.id);
    let card = runCardNodes.get(run.id);
    if (!card) {
      card = createRunCard(run);
      runCardNodes.set(run.id, card);
    } else {
      updateRunCard(card, run);
    }
    if (card.previousElementSibling !== cursor || (cursor === null && card !== listEl.firstElementChild)) {
      listEl.insertBefore(card, cursor ? cursor.nextSibling : listEl.firstElementChild);
    }
    cursor = card;
  }

  for (const [id, card] of runCardNodes) {
    if (!seen.has(id)) {
      card.remove();
      runCardNodes.delete(id);
    }
  }

  $('records-total').textContent = state.runsTotal;
  $('runs-empty').hidden = state.runs.length > 0;
  $('load-more-btn').hidden = state.runs.length >= state.runsTotal || state.runs.length === 0;
  scroller.scrollTop = savedTop;
}

function refreshSelectionHighlight() {
  document.querySelectorAll('.run-card').forEach((card) => {
    card.classList.toggle('selected', card.dataset.id === state.selectedId);
  });
}

const starPendingIds = new Set();

async function toggleRunStar(id) {
  if (starPendingIds.has(id)) return;
  starPendingIds.add(id);
  const run = state.runs.find((r) => r.id === id);
  const currentStarred = id === state.selectedId && state.detail
    ? !!state.detail.starred
    : !!(run && run.starred);
  const next = !currentStarred;

  if (run) { run.starred = next; updateRunCard(runCardNodes.get(id), run); }
  if (state.detail && state.selectedId === id) {
    state.detail.starred = next;
    renderDetailStar();
  }
  try {
    const updated = await api('/api/runs/' + encodeURIComponent(id), {
      method: 'PATCH',
      body: { starred: next }
    });
    const item = state.runs.find((r) => r.id === id);
    if (item && updated && typeof updated.starred === 'boolean') {
      item.starred = updated.starred;
      updateRunCard(runCardNodes.get(id), item);
    }
    if (state.detail && state.selectedId === id && updated) {
      state.detail.starred = updated.starred;
      renderDetailStar();
    }
    if (state.filter === 'starred') fetchRuns({ mode: 'reset' });
    fetchStats();
    toast(next ? '已添加星标，自动清理不会删除该记录' : '已取消星标');
  } catch (err) {
    if (run) { run.starred = !next; updateRunCard(runCardNodes.get(id), run); }
    if (state.detail && state.selectedId === id) {
      state.detail.starred = !next;
      renderDetailStar();
    }
    toast('更新星标失败：' + err.message, 'error');
  } finally {
    starPendingIds.delete(id);
  }
}

async function deleteRunById(id) {
  const run = state.runs.find((r) => r.id === id) || (state.detail && state.detail.id === id ? state.detail : null);
  const name = run ? run.title : id;
  if (!window.confirm('确定删除记录「' + name + '」吗？此操作不可恢复。')) return;

  try {
    await api('/api/runs/' + encodeURIComponent(id), { method: 'DELETE' });
    toast('已删除记录。', 'success');
    await afterRecordRemoved(id);
  } catch (err) {
    if (err.status === 409) {
      const wantStop = window.confirm('任务仍在进行中，无法直接删除。\n是否现在发送停止请求？停止完成后再删除记录。');
      if (wantStop) {
        try {
          await api('/api/runs/' + encodeURIComponent(id) + '/cancel', { method: 'POST' });
          toast('已请求停止该任务，稍后可在列表中删除。', 'success');
          refreshRunsAndStats();
        } catch (cancelErr) {
          toast('停止任务失败：' + cancelErr.message, 'error');
        }
      }
      return;
    }
    toast('删除失败：' + err.message, 'error');
  }
}

async function afterRecordRemoved(id) {
  const wasSelected = state.selectedId === id;
  if (wasSelected) {
    closeStream();
    state.selectedId = null;
    state.detail = null;
  }
  await Promise.all([fetchRuns({ mode: 'reset' }), fetchStats()]);
  if (wasSelected) {
    const next = state.runs[0];
    if (next) {
      await selectRun(next.id);
    } else {
      renderDetailEmpty();
    }
  } else if (!state.detail) {
    renderDetailEmpty();
  }
}

function setupRecordsPanel() {
  let searchTimer = null;
  $('records-search').addEventListener('input', (e) => {
    clearTimeout(searchTimer);
    const value = e.target.value;
    searchTimer = setTimeout(() => {
      state.query = value.trim();
      fetchRuns({ mode: 'reset' });
    }, 300);
  });

  document.querySelectorAll('.filter-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.filter = btn.dataset.filter;
      syncFilterTabs();
      fetchRuns({ mode: 'reset' });
      $('runs-scroll').scrollTop = 0;
    });
  });

  $('load-more-btn').addEventListener('click', async () => {
    $('load-more-btn').disabled = true;
    try {
      await fetchRuns({ mode: 'more' });
    } finally {
      $('load-more-btn').disabled = false;
    }
  });

  $('queue-pill').addEventListener('click', () => {
    if (window.innerWidth < 900) setMobileTab('records');
    state.filter = 'active';
    syncFilterTabs();
    fetchRuns({ mode: 'reset' });
    $('runs-scroll').scrollTo({ top: 0, behavior: 'smooth' });
  });
}

async function refreshRunsAndStats() {
  await Promise.all([fetchRuns({ mode: 'silent' }), fetchStats()]);
}

/* ---------- SSE 实时流 ---------- */

function closeStream() {
  if (state.source) {
    try { state.source.close(); } catch (err) { /* ignore */ }
    state.source = null;
  }
}

const STREAM_SCALAR_KEYS = [
  'title', 'starred', 'status', 'phase', 'hosts_total', 'hosts_done', 'open_ports_total',
  'ports_scanned', 'ports_total', 'started_at', 'finished_at', 'duration_ms', 'error', 'command'
];

function openStream(id) {
  closeStream();
  if (!state.detail || (state.detail.status !== 'queued' && state.detail.status !== 'running')) return;

  let source;
  try {
    source = new EventSource('/api/runs/' + encodeURIComponent(id) + '/events');
  } catch (err) {
    return;
  }
  state.source = source;
  let isFirstFrame = true;

  source.onmessage = (message) => {
    if (state.source !== source || state.selectedId !== id) return;
    let delta;
    try {
      delta = JSON.parse(message.data);
    } catch (err) {
      return;
    }
    // 首帧携带全量缓冲日志，替换本地日志避免重复
    if (isFirstFrame) {
      delta.events_reset = true;
      isFirstFrame = false;
    }
    applyStreamDelta(delta);

    if (delta.done || delta.status === 'finished' || delta.status === 'failed' || delta.status === 'cancelled') {
      closeStream();
      finalizeSelectedRun(id);
    }
  };

  source.onerror = () => {
    if (state.source !== source) return;
    closeStream();
    state.lastStreamErrorAt = Date.now();
    // SSE 断线时主动拉取一次完整快照兜底
    reloadSelectedDetail({ preserveView: true });
  };
}

function applyStreamDelta(delta) {
  if (!state.detail) return;
  for (const key of STREAM_SCALAR_KEYS) {
    if (delta[key] !== undefined) state.detail[key] = delta[key];
  }
  if (Array.isArray(delta.hosts)) {
    for (const h of delta.hosts) {
      if (!h || !h.ip) continue;
      const existing = state.hostsMap.get(h.ip);
      if (existing) {
        Object.assign(existing, h);
      } else {
        const copy = Object.assign({}, h);
        state.hostsMap.set(h.ip, copy);
      }
    }
  }
  if (delta.events_reset) {
    state.logs = [];
    state.renderedLogCount = 0;
    $('log-view').textContent = '';
  }
  if (Array.isArray(delta.events) && delta.events.length) {
    for (const ev of delta.events) state.logs.push(ev);
  }

  renderDetailHeader();
  renderKpisAndProgress();
  renderHosts();
  appendLogEvents();

  // 同步左栏卡片上的实时数字与状态
  const summary = state.runs.find((r) => r.id === state.selectedId);
  if (summary) {
    Object.assign(summary, {
      title: state.detail.title,
      status: state.detail.status,
      phase: state.detail.phase,
      open_ports_total: state.detail.open_ports_total,
      ports_scanned: state.detail.ports_scanned,
      ports_total: state.detail.ports_total,
      hosts_done: state.detail.hosts_done,
      hosts_total: state.detail.hosts_total,
      starred: state.detail.starred
    });
    const card = runCardNodes.get(summary.id);
    if (card) updateRunCard(card, summary);
  }
}

async function finalizeSelectedRun(id) {
  await refreshRunsAndStats();
  if (state.selectedId !== id) return;
  await reloadSelectedDetail({ preserveView: true });
}

async function reloadSelectedDetail(opts) {
  const options = opts || {};
  if (!state.selectedId) return;
  const id = state.selectedId;
  const token = ++state.detailToken;
  try {
    const detail = await api('/api/runs/' + encodeURIComponent(id) + '?include_closed=' + (state.includeClosed ? 'true' : 'false'));
    if (token !== state.detailToken || state.selectedId !== id) return;
    applyDetailSnapshot(detail, { preserveTab: true });
    if (detail.status === 'queued' || detail.status === 'running') {
      openStream(id);
    }
  } catch (err) {
    if (!options.preserveView) toast(err.message, 'error');
  }
}

/* ---------- 右栏：详情与结果 ---------- */

function applyDetailSnapshot(detail, opts) {
  state.detail = detail;
  state.includeClosed = !!detail.closed_ports_included;
  state.hostsMap = new Map();
  for (const h of (detail.hosts || [])) state.hostsMap.set(h.ip, Object.assign({}, h));
  if (Array.isArray(detail.events)) {
    state.logs = detail.events.slice();
  }
  state.renderedLogCount = 0;
  state.hostViews.clear();
  state.hostFilterKey = '';
  $('host-list').textContent = '';
  $('log-view').textContent = '';

  renderDetailShell();
  renderHosts(true);
  appendLogEvents(true);
  renderCommand(detail.command || 'rustscan');
  updateDiffBaseLabel();
  if (!opts || !opts.preserveTab) {
    state.diffData = null;
    state.diffCandidatesLoaded = false;
    state.diffSeq++;
    $('diff-target-select').value = '';
    $('diff-result').hidden = true;
    $('diff-empty').hidden = false;
    $('diff-auto-note').textContent = '选择对比记录后自动计算差集';
  }
}

function renderDetailEmpty() {
  closeStream();
  state.selectedId = null;
  state.detail = null;
  state.hostsMap = new Map();
  state.detailToken++;
  $('detail-empty').hidden = false;
  $('detail-view').hidden = true;
  refreshSelectionHighlight();
}

async function selectRun(id, opts) {
  if (!id) return;
  closeStream();
  const options = opts || {};
  state.selectedId = id;
  const token = ++state.detailToken;
  state.detail = null;
  state.includeClosed = false;
  refreshSelectionHighlight();

  try {
    const detail = await api('/api/runs/' + encodeURIComponent(id) + '?include_closed=false');
    if (token !== state.detailToken || state.selectedId !== id) return;
    applyDetailSnapshot(detail);
    if (detail.status === 'queued' || detail.status === 'running') openStream(id);
  } catch (err) {
    if (token !== state.detailToken || state.selectedId !== id) return;
    toast('无法加载任务详情：' + err.message, 'error');
    if (err.status === 404) {
      state.selectedId = null;
      state.detail = null;
      await fetchRuns({ mode: 'reset' });
      if (state.runs[0]) {
        await selectRun(state.runs[0].id);
      } else {
        renderDetailEmpty();
      }
    }
  }
}

function renderDetailShell() {
  if (!state.detail) return;
  $('detail-empty').hidden = true;
  $('detail-view').hidden = false;
  renderDetailHeader();
  renderKpisAndProgress();
  renderDetailStar();
  renderCommand(state.detail.command || 'rustscan');
}

function renderDetailStar() {
  $('detail-star').classList.toggle('active', !!(state.detail && state.detail.starred));
}

function renderDetailHeader() {
  const d = state.detail;
  if (!d) return;
  if (!$('detail-title-edit-wrap').hidden) {
    // 正在行内编辑时避免轮询覆盖输入框
  } else {
    $('detail-title').textContent = d.title || '未命名任务';
  }
  const badge = $('detail-status');
  badge.className = 'status-badge ' + (d.status || 'queued');
  badge.textContent = STATUS_TEXT[d.status] || d.status || '—';

  const label = d.targets_label || (d.targets || []).join(', ') || '—';
  $('detail-subline').textContent = label + (d.ports_label ? ' · 端口 ' + d.ports_label : '') + ' · 创建于 ' + formatDateTime(d.created_at);

  const active = d.status === 'queued' || d.status === 'running';
  $('detail-cancel').hidden = !active;
  $('detail-delete').disabled = false;
  updateRerunControls();
}

function renderKpisAndProgress() {
  const d = state.detail;
  if (!d) return;
  const phase = PHASE_TEXT[d.phase] || d.phase || '—';
  $('phase-card').hidden = !(d.status === 'running' || d.status === 'queued');

  const hostsTotal = d.hosts_total != null ? d.hosts_total : state.hostsMap.size;
  $('kpi-hosts').textContent = hostsTotal;
  $('kpi-hosts-sub').textContent = '已完成 ' + (d.hosts_done || 0) + ' / 已加载 ' + state.hostsMap.size;
  $('kpi-ports').textContent = d.open_ports_total != null ? d.open_ports_total : 0;
  $('kpi-targets-sub').textContent = (d.targets_total || 0) + ' 个扫描目标';

  let duration = d.duration_ms;
  if ((d.status === 'running') && duration == null && d.started_at) {
    duration = Date.now() - d.started_at;
  }
  $('kpi-time').textContent = formatDuration(duration);
  $('kpi-created-sub').textContent = d.finished_at ? '结束于 ' + formatClock(d.finished_at) : (d.started_at ? '开始于 ' + formatClock(d.started_at) : relativeTime(d.created_at));

  let pct = 0;
  let label = phase;
  if (d.status === 'finished') {
    pct = 100;
    label = '扫描完成';
  } else if (d.phase === 'scanning' && d.ports_total > 0) {
    pct = Math.min(100, Math.round(((d.ports_scanned || 0) / d.ports_total) * 100));
    label = '端口扫描 · ' + (d.ports_scanned || 0) + '/' + d.ports_total + ' 端口';
  } else if (d.status === 'queued') {
    pct = 0;
    label = '排队等待调度中';
  } else if (d.hosts_total > 0) {
    pct = Math.min(100, Math.round(((d.hosts_done || 0) / d.hosts_total) * 100));
    label = phase + ' · ' + (d.hosts_done || 0) + '/' + d.hosts_total + ' 主机';
  }
  $('detail-progress-text').textContent = label;
  $('detail-progress-pct').textContent = pct + '%';
  $('detail-progress-bar').style.width = pct + '%';
  $('detail-progress-bar').classList.toggle('done', d.status === 'finished');

  const errorBanner = $('detail-error');
  errorBanner.hidden = !(d.status === 'failed' || d.error);
  if (!errorBanner.hidden) errorBanner.textContent = d.error || '扫描失败，请查看实时日志获取详情。';

  const warnBanner = $('detail-warnings');
  const warnings = d.warnings || [];
  warnBanner.hidden = warnings.length === 0;
  if (warnings.length) {
    warnBanner.textContent = '';
    const list = document.createElement('ul');
    for (const w of warnings) {
      const li = document.createElement('li');
      li.textContent = w;
      list.appendChild(li);
    }
    warnBanner.appendChild(list);
  }
}

function hostVisible(host, search, onlyOpen) {
  const open = host.open_ports || [];
  if (onlyOpen && open.length === 0) return false;
  if (!search) return true;
  const portsText = open.map((p) => p.port + ' ' + (p.protocol || 'tcp') + ' ' + service(p.port)).join(' ');
  const closedText = (host.closed_ports || []).join(' ');
  return (host.ip + ' ' + (host.hostname || '') + ' ' + portsText + ' ' + closedText).toLowerCase().includes(search);
}

function createHostCard() {
  const card = document.createElement('article');
  card.className = 'host-card';
  const head = document.createElement('div');
  head.className = 'host-card-head';
  const ip = document.createElement('span');
  ip.className = 'host-ip';
  const name = document.createElement('span');
  name.className = 'host-name';
  const count = document.createElement('span');
  count.className = 'host-port-count';
  const stateBadge = document.createElement('span');
  stateBadge.className = 'host-state';
  head.appendChild(ip);
  head.appendChild(name);
  head.appendChild(count);
  head.appendChild(stateBadge);

  const chips = document.createElement('div');
  chips.className = 'port-chips';
  const closed = document.createElement('div');
  closed.className = 'closed-ports-text';
  card.appendChild(head);
  card.appendChild(chips);
  card.appendChild(closed);
  return { card, ip, name, count, stateBadge, chips, closed, renderedPortsKey: '', closedText: '', expanded: false, lastOpenRef: null, lastScanning: null, lastExpanded: null };
}

function updateHostCard(view, host, isActive) {
  view.ip.textContent = host.ip;
  view.name.textContent = host.hostname || '';
  view.count.textContent = (host.open_ports || []).length + ' 开放';
  const scanning = isActive && !host.done;
  view.stateBadge.classList.toggle('scanning', scanning);
  view.stateBadge.textContent = scanning ? '扫描中…' : (host.done ? '已完成' : '等待扫描');

  // Skip full re-render when nothing relevant changed (saves CPU on large sweeps).
  const unchanged = view.lastOpenRef === host.open_ports
    && view.lastScanning === scanning
    && view.lastExpanded === view.expanded;
  if (unchanged) {
    updateClosedOnly(view, host);
    return;
  }
  view.lastOpenRef = host.open_ports;
  view.lastScanning = scanning;
  view.lastExpanded = view.expanded;

  const searchTerm = text('host-search').toLowerCase().trim();
  const openPorts = (host.open_ports || []).slice().sort((a, b) => {
    if (searchTerm) {
      const ma = (String(a.port) + ' ' + (a.protocol || 'tcp') + ' ' + service(a.port)).includes(searchTerm) ? 0 : 1;
      const mb = (String(b.port) + ' ' + (b.protocol || 'tcp') + ' ' + service(b.port)).includes(searchTerm) ? 0 : 1;
      if (ma !== mb) return ma - mb;
    }
    return a.port - b.port || String(a.protocol || 'tcp').localeCompare(String(b.protocol || 'tcp'));
  });

  const capLimit = 30;
  const needCap = !view.expanded && openPorts.length > capLimit;
  const shownPorts = needCap ? openPorts.slice(0, capLimit) : openPorts;
  const key = openPorts.map((p) => p.port + '/' + (p.protocol || 'tcp')).join(',') + '|' + (view.expanded ? 'all' : 'top');
  if (key !== view.renderedPortsKey) {
    view.renderedPortsKey = key;
    view.chips.textContent = '';
    if (openPorts.length === 0) {
      const empty = document.createElement('span');
      empty.className = 'hint';
      empty.textContent = scanning ? '正在探测端口…' : '未发现开放端口';
      view.chips.appendChild(empty);
    } else {
      for (const entry of shownPorts) {
        const chip = document.createElement('span');
        const proto = entry.protocol || 'tcp';
        chip.className = 'port-chip' + (proto === 'udp' ? ' udp' : '');
        const num = document.createElement('span');
        num.className = 'port-number';
        num.textContent = String(entry.port);
        chip.appendChild(num);
        const svc = service(entry.port);
        if (svc) {
          const label = document.createElement('span');
          label.className = 'service';
          label.textContent = svc;
          chip.appendChild(label);
        }
        const pEl = document.createElement('span');
        pEl.className = 'proto';
        pEl.textContent = proto;
        chip.appendChild(pEl);
        view.chips.appendChild(chip);
      }
      if (openPorts.length > capLimit) {
        const toggleBtn = document.createElement('button');
        toggleBtn.type = 'button';
        toggleBtn.className = 'chip-more-btn';
        toggleBtn.textContent = view.expanded
          ? '收起（仅显示前 ' + capLimit + ' 个）'
          : '展开全部 ' + openPorts.length + ' 个端口';
        toggleBtn.addEventListener('click', () => {
          view.expanded = !view.expanded;
          view.renderedPortsKey = '';
          updateHostCard(view, host, isActive);
        });
        view.chips.appendChild(toggleBtn);
      }
    }
  }

  updateClosedOnly(view, host);
}

function updateClosedOnly(view, host) {
  const closedList = host.closed_ports || [];
  const closedText = state.includeClosed && closedList.length > 0 ? '关闭端口 (' + closedList.length + '): ' + closedList.slice(0, 80).join(', ') + (closedList.length > 80 ? ' …' : '') : '';
  if (closedText !== view.closedText) {
    view.closedText = closedText;
    view.closed.textContent = closedText;
    view.closed.hidden = !closedText;
  }
}

function renderHosts(forceReset) {
  if (!state.detail) return;
  const listEl = $('host-list');
  const search = text('host-search').toLowerCase().trim();
  const onlyOpen = bool('filter-open');
  const filterKey = search + '|' + (onlyOpen ? '1' : '0') + '|' + (state.includeClosed ? 'c' : '-');
  if (forceReset || state.hostFilterKey !== filterKey) {
    state.hostFilterKey = filterKey;
    state.hostViews.clear();
    state.hostRenderLimit = 100;
    listEl.textContent = '';
  }
  if (!state.hostRenderLimit) state.hostRenderLimit = 100;

  const isActive = state.detail.status === 'running';
  const allHosts = Array.from(state.hostsMap.values());
  const visible = allHosts.filter((h) => hostVisible(h, search, onlyOpen));
  const pageHosts = visible.slice(0, state.hostRenderLimit);
  const seen = new Set();

  let cursor = null;
  for (const host of pageHosts) {
    seen.add(host.ip);
    let view = state.hostViews.get(host.ip);
    if (!view) {
      view = createHostCard();
      state.hostViews.set(host.ip, view);
      updateHostCard(view, host, isActive);
    } else {
      updateHostCard(view, host, isActive);
    }
    if (view.card.previousElementSibling !== cursor || (cursor === null && view.card !== listEl.firstElementChild)) {
      listEl.insertBefore(view.card, cursor ? cursor.nextSibling : listEl.firstElementChild);
    }
    cursor = view.card;
  }

  for (const [ip, view] of state.hostViews) {
    if (!seen.has(ip)) {
      view.card.remove();
      state.hostViews.delete(ip);
    }
  }

  let moreBar = listEl.querySelector(':scope > .host-more-bar');
  if (!moreBar) {
    moreBar = document.createElement('div');
    moreBar.className = 'host-more-bar';
    listEl.appendChild(moreBar);
  }
  if (visible.length > pageHosts.length) {
    moreBar.hidden = false;
    moreBar.textContent = '';
    const info = document.createElement('span');
    info.className = 'hint';
    info.textContent = '已显示 ' + pageHosts.length + ' / ' + visible.length + ' 台主机（分批渲染防卡顿）';
    const moreBtn = document.createElement('button');
    moreBtn.type = 'button';
    moreBtn.className = 'btn btn-secondary btn-sm';
    moreBtn.textContent = '再显示 200 台';
    moreBtn.addEventListener('click', () => {
      state.hostRenderLimit += 200;
      renderHosts(false);
    });
    moreBar.appendChild(info);
    moreBar.appendChild(moreBtn);
    if (visible.length - pageHosts.length > 200) {
      const allBtn = document.createElement('button');
      allBtn.type = 'button';
      allBtn.className = 'btn btn-ghost btn-sm';
      allBtn.textContent = '全部展开';
      allBtn.addEventListener('click', () => {
        state.hostRenderLimit = visible.length;
        renderHosts(false);
      });
      moreBar.appendChild(allBtn);
    }
    listEl.appendChild(moreBar);
  } else {
    moreBar.hidden = true;
  }

  $('host-empty').hidden = visible.length > 0;
  if (visible.length === 0) {
    $('host-empty-text').textContent = search || onlyOpen
      ? '没有符合当前过滤条件的主机'
      : (isActive || state.detail.status === 'queued' ? '暂未发现结果，扫描数据将实时汇入' : '未发现开放端口');
  }
}

function appendLogEvents(force) {
  if (force || state.renderedLogCount > state.logs.length) {
    state.renderedLogCount = 0;
    $('log-view').textContent = '';
  }
  const view = $('log-view');
  const fragment = document.createDocumentFragment();
  for (let i = state.renderedLogCount; i < state.logs.length; i++) {
    const ev = state.logs[i];
    const line = document.createElement('span');
    line.className = 'log-line ' + (ev.level || 'info');
    const ts = document.createElement('span');
    ts.className = 'log-ts';
    ts.textContent = formatClock(ev.at);
    line.appendChild(ts);
    line.appendChild(document.createTextNode(String(ev.text || '')));
    fragment.appendChild(line);
  }
  view.appendChild(fragment);
  state.renderedLogCount = state.logs.length;
  $('log-count').textContent = state.logs.length + ' 条日志';
  if (bool('auto-scroll')) view.scrollTop = view.scrollHeight;
}

function renderCommand(command) {
  $('command-text').textContent = command || 'rustscan';
}

async function loadClosedPorts() {
  if (!state.detail || state.selectedId !== state.detail.id || state.loadingClosed) return;
  const id = state.detail.id;
  state.loadingClosed = true;
  try {
    const detail = await api('/api/runs/' + encodeURIComponent(id) + '?include_closed=true');
    if (state.selectedId !== id) return;
    applyDetailSnapshot(detail, { preserveTab: true });
    state.includeClosed = true;
    renderDetailHeader();
    renderHosts(true);
    if (detail.status === 'queued' || detail.status === 'running') openStream(id);
  } catch (err) {
    toast('加载关闭端口失败：' + err.message, 'error');
  } finally {
    state.loadingClosed = false;
  }
}

/* ---------- 详情操作：重命名 / 星标 / 停止 / 重跑 / 导出 ---------- */

function setupInlineTitleEdit() {
  const wrap = $('detail-title-edit-wrap');
  const input = $('detail-title-input');
  let saving = false;
  let cancelling = false;

  const startEdit = () => {
    if (!state.detail) return;
    cancelling = false;
    $('detail-title').hidden = true;
    $('detail-title-edit').hidden = true;
    wrap.hidden = false;
    input.value = state.detail.title || '';
    input.focus();
    input.select();
  };

  const finishEdit = (commit) => {
    if (wrap.hidden || saving) return;
    const original = state.detail ? state.detail.title : '';
    const value = input.value.trim();
    if (!commit || cancelling || value === original) {
      wrap.hidden = true;
      $('detail-title').hidden = false;
      $('detail-title-edit').hidden = false;
      $('detail-title').textContent = original || '未命名任务';
      return;
    }
    if (!value) {
      toast('任务名称不能为空，已还原。', 'error');
      wrap.hidden = true;
      $('detail-title').hidden = false;
      $('detail-title-edit').hidden = false;
      $('detail-title').textContent = original || '未命名任务';
      return;
    }
    if (value.length > 80) {
      toast('任务名称不能超过 80 字，已还原。', 'error');
      wrap.hidden = true;
      $('detail-title').hidden = false;
      $('detail-title-edit').hidden = false;
      $('detail-title').textContent = original || '未命名任务';
      return;
    }

    const id = state.selectedId;
    saving = true;
    api('/api/runs/' + encodeURIComponent(id), { method: 'PATCH', body: { title: value } })
      .then((updated) => {
        if (state.selectedId === id && state.detail) {
          state.detail.title = (updated && updated.title) || value;
          $('detail-title').textContent = state.detail.title;
        }
        const run = state.runs.find((r) => r.id === id);
        if (run) {
          run.title = value;
          const card = runCardNodes.get(id);
          if (card) updateRunCard(card, run);
        }
        toast('任务名称已更新。', 'success');
      })
      .catch((err) => {
        toast('重命名失败：' + err.message, 'error');
        $('detail-title').textContent = original;
      })
      .finally(() => {
        saving = false;
        wrap.hidden = true;
        $('detail-title').hidden = false;
        $('detail-title-edit').hidden = false;
      });
  };

  $('detail-title-edit').addEventListener('click', startEdit);
  wrap.addEventListener('submit', (e) => {
    e.preventDefault();
    finishEdit(true);
  });
  input.addEventListener('blur', () => finishEdit(!cancelling));
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      cancelling = true;
      finishEdit(false);
    }
  });
}

const RERUN_MODE_KEY = 'fps.rerunMode';

function getRerunMode() {
  try {
    const saved = localStorage.getItem(RERUN_MODE_KEY) || localStorage.getItem('netwarden.rerunMode');
    return saved === 'new' ? 'new' : 'in_place';
  } catch (err) {
    return 'in_place';
  }
}

function setRerunMode(mode) {
  try { localStorage.setItem(RERUN_MODE_KEY, mode === 'new' ? 'new' : 'in_place'); } catch (err) { /* ignore */ }
  updateRerunControls();
}

function closeRerunMenu() {
  const menu = $('rerun-menu');
  if (menu) menu.hidden = true;
  const caret = $('rerun-caret');
  if (caret) caret.setAttribute('aria-expanded', 'false');
}

function updateRerunControls() {
  const mode = getRerunMode();
  const label = $('rerun-main-label');
  if (label) label.textContent = mode === 'in_place' ? '原地复扫' : '新建复扫';
  document.querySelectorAll('.rerun-option').forEach((opt) => {
    opt.classList.toggle('selected', opt.dataset.rerunMode === mode);
  });
  const mainBtn = $('detail-rerun');
  if (mainBtn) {
    const active = !!(state.detail && (state.detail.status === 'queued' || state.detail.status === 'running'));
    mainBtn.disabled = active && mode === 'in_place';
    mainBtn.title = (active && mode === 'in_place')
      ? '当前记录正在运行/排队，可点右侧箭头选「新建复扫」'
      : (mode === 'in_place' ? '刷新本条记录，不新增卡片（上次结果自动留作 Diff 基线）' : '新建一条同名记录执行，原记录保留');
  }
}

async function rerunSelected(forceMode) {
  if (!state.detail) return;
  const mode = (forceMode === 'new' || forceMode === 'in_place') ? forceMode : getRerunMode();
  const id = state.detail.id;
  closeRerunMenu();
  const mainBtn = $('detail-rerun');
  const caret = $('rerun-caret');
  mainBtn.disabled = true;
  caret.disabled = true;
  try {
    const created = await api('/api/runs/' + encodeURIComponent(id) + '/rerun', { method: 'POST', body: { mode } });
    if (mode === 'in_place') {
      toast('已开始原地复扫：不新增记录，上次结果已存为对比基线。', 'success');
    } else {
      toast('已新建一条记录复扫，原记录完整保留。', 'success');
    }
    await refreshRunsAndStats();
    await selectRun(created.id);
    if (window.innerWidth < 900) setMobileTab('results');
  } catch (err) {
    toast((mode === 'in_place' ? '原地复扫失败：' : '新建复扫失败：') + err.message, 'error');
  } finally {
    caret.disabled = false;
    updateRerunControls();
  }
}

function setupRerunSplit() {
  updateRerunControls();
  $('rerun-caret').addEventListener('click', (e) => {
    e.stopPropagation();
    closeExportMenu();
    const menu = $('rerun-menu');
    const nextHidden = !menu.hidden;
    menu.hidden = nextHidden;
    $('rerun-caret').setAttribute('aria-expanded', nextHidden ? 'false' : 'true');
  });
  document.querySelectorAll('.rerun-option').forEach((opt) => {
    opt.addEventListener('click', (e) => {
      e.stopPropagation();
      const mode = opt.dataset.rerunMode === 'new' ? 'new' : 'in_place';
      setRerunMode(mode);
      rerunSelected(mode);
    });
  });
  document.addEventListener('click', (e) => {
    const group = $('rerun-group');
    if (group && !group.contains(e.target)) closeRerunMenu();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeRerunMenu();
  });
}

async function cancelSelected() {
  if (!state.detail) return;
  const id = state.detail.id;
  const btn = $('detail-cancel');
  btn.disabled = true;
  try {
    await api('/api/runs/' + encodeURIComponent(id) + '/cancel', { method: 'POST' });
    toast('已发送停止请求，已发现的端口结果将保留。');
    await refreshRunsAndStats();
  } catch (err) {
    toast('停止失败：' + err.message, 'error');
  } finally {
    btn.disabled = false;
  }
}

function exportCurrentJSON() {
  if (!state.detail) return;
  const payload = Object.assign({}, state.detail, {
    hosts: Array.from(state.hostsMap.values())
  });
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json;charset=utf-8' });
  downloadBlob(blob, 'fps-' + safeFileName(state.detail.title) + '-' + shortId(state.detail.id) + '.json');
}

function exportCurrentCSV() {
  if (!state.detail) return;
  const rows = [['ip', 'port', 'protocol', 'service', 'target']];
  for (const host of state.hostsMap.values()) {
    for (const entry of (host.open_ports || [])) {
      rows.push([
        host.ip,
        String(entry.port),
        entry.protocol || 'tcp',
        service(entry.port),
        hostPort(host.ip, entry.port)
      ]);
    }
  }
  const csv = rows.map((row) => row.map(escapeCsvCell).join(',')).join('\r\n');
  downloadBlob(new Blob(['\uFEFF' + csv], { type: 'text/csv;charset=utf-8' }), 'fps-' + safeFileName(state.detail.title) + '-' + shortId(state.detail.id) + '.csv');
}

function copyOpenTargets() {
  if (!state.detail) return;
  const targets = new Set();
  for (const host of state.hostsMap.values()) {
    for (const entry of (host.open_ports || [])) {
      targets.add(hostPort(host.ip, entry.port));
    }
  }
  if (targets.size === 0) {
    toast('当前没有开放端口可复制。', 'warning');
    return;
  }
  copyText(Array.from(targets).join('\n'), '目标端口（共 ' + targets.size + ' 个）');
}

function switchResultTab(tab) {
  state.activeResultTab = tab;
  document.querySelectorAll('.result-tab').forEach((btn) => {
    const active = btn.dataset.tab === tab;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
  });
  document.querySelectorAll('#detail-view .tab-panel').forEach((panel) => {
    panel.hidden = panel.id !== 'tab-' + tab;
  });
  if (tab === 'diff') {
    updateDiffBaseLabel();
    const ready = state.diffCandidatesLoaded ? Promise.resolve(true) : loadDiffCandidates();
    ready.then((ok) => { if (ok) autoRunDiffIfReady(); });
  }
}

/* ---------- 对比 Diff ---------- */

function updateDiffBaseLabel() {
  if (!state.detail) return;
  $('diff-base-label').textContent = state.detail.title + '（ID: ' + shortId(state.detail.id) + '）';
  $('diff-base-label').title = state.detail.title;
}

async function loadDiffCandidates() {
  if (!state.detail) return;
  try {
    const data = await api('/api/runs?limit=100');
    const select = $('diff-target-select');
    const prev = select.value;
    select.textContent = '';
    const placeholder = document.createElement('option');
    placeholder.value = '';
    placeholder.textContent = '请选择要对比的历史记录';
    select.appendChild(placeholder);
    if (state.detail && state.detail.has_previous) {
      const prevOpt = document.createElement('option');
      prevOpt.value = '__prev__';
      prevOpt.textContent = '上一次执行基线（原地复扫前的结果快照）';
      select.appendChild(prevOpt);
    }

    for (const item of (data.items || [])) {
      if (item.id === state.selectedId) continue;
      const opt = document.createElement('option');
      opt.value = item.id;
      opt.textContent = '[' + (STATUS_TEXT[item.status] || item.status) + '] ' + item.title + ' · ' + formatDateTime(item.created_at);
      select.appendChild(opt);
    }
    if (Array.from(select.options).some((o) => o.value === prev)) select.value = prev;
    state.diffCandidatesLoaded = true;
    return true;
  } catch (err) {
    toast('加载对比候选记录失败：' + err.message, 'error');
    return false;
  }
}

function extractOpenMap(detail) {
  const map = new Map();
  for (const host of (detail.hosts || [])) {
    for (const entry of (host.open_ports || [])) {
      const proto = entry.protocol || 'tcp';
      const key = host.ip + ':' + entry.port + '/' + proto;
      map.set(key, { key, ip: host.ip, port: entry.port, protocol: proto });
    }
  }
  return map;
}

function sortDiffEntries(list) {
  return list.slice().sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }) || a.port - b.port || a.protocol.localeCompare(b.protocol));
}

function autoRunDiffIfReady() {
  if (!state.detail || state.activeResultTab !== 'diff') return;
  const select = $('diff-target-select');
  if (select.value) {
    runDiff();
  } else if (state.detail.has_previous) {
    select.value = '__prev__';
    runDiff();
  }
}

function onDiffTargetChange() {
  const v = $('diff-target-select').value;
  if (!v) {
    state.diffSeq++;
    state.diffData = null;
    $('diff-result').hidden = true;
    $('diff-empty').hidden = false;
    $('diff-auto-note').textContent = '选择对比记录后自动计算差集';
    return;
  }
  runDiff();
}

async function runDiff() {
  if (!state.detail) return;
  const baseId = state.detail.id;
  const compareId = $('diff-target-select').value;
  const seq = ++state.diffSeq;
  const note = $('diff-auto-note');
  if (!compareId) {
    note.textContent = '请先选择要对比的历史记录';
    return;
  }
  if (compareId === baseId && compareId !== '__prev__') {
    toast('对比记录不能与当前基准记录相同。', 'warning');
    note.textContent = '对比记录不能与基准记录相同';
    return;
  }

  const cacheKey = baseId + '|' + (state.detail.finished_at || state.detail.status) + '|' + compareId;
  const cached = state.diffCache.get(cacheKey);
  if (cached) {
    state.diffData = cached;
    renderDiffResult();
    note.textContent = '已自动对比（本地缓存）';
    return;
  }

  note.textContent = '正在计算差异…';
  try {
    const compareReq = compareId === '__prev__'
      ? api('/api/runs/' + encodeURIComponent(baseId) + '/previous').then((prev) => {
          if (!prev || !prev.has_previous) {
            throw new Error('该记录暂无「上一次执行」基线（原地复扫后会自动生成）');
          }
          return {
            title: '上一次执行' + (prev.finished_at ? '（' + formatDateTime(prev.finished_at) + '）' : ''),
            hosts: prev.hosts || []
          };
        })
      : api('/api/runs/' + encodeURIComponent(compareId) + '?include_closed=false');
    const [baseDetail, compareDetail] = await Promise.all([
      api('/api/runs/' + encodeURIComponent(baseId) + '?include_closed=false'),
      compareReq
    ]);
    if (state.selectedId !== baseId || seq !== state.diffSeq) return;

    const baseMap = extractOpenMap(baseDetail);
    const compareMap = extractOpenMap(compareDetail);
    const added = [];
    const removed = [];
    let unchanged = 0;

    for (const [key, item] of baseMap) {
      if (compareMap.has(key)) unchanged++;
      else added.push(item);
    }
    for (const [key, item] of compareMap) {
      if (!baseMap.has(key)) removed.push(item);
    }

    const result = {
      baseTitle: baseDetail.title,
      compareTitle: compareDetail.title,
      baseId,
      compareId,
      added: sortDiffEntries(added),
      removed: sortDiffEntries(removed),
      unchanged
    };
    if (state.diffCache.size >= 30) state.diffCache.delete(state.diffCache.keys().next().value);
    state.diffCache.set(cacheKey, result);
    state.diffData = result;
    renderDiffResult();
    note.textContent = '已自动对比 · 切换记录将重新计算';
  } catch (err) {
    if (seq !== state.diffSeq) return;
    note.textContent = '对比未完成，可重新选择记录重试';
    toast('对比失败：' + err.message, 'error');
  }
}

function renderDiffList(container, items, kind, emptyText) {
  container.textContent = '';
  if (!items.length) {
    const empty = document.createElement('div');
    empty.className = 'diff-none';
    empty.textContent = emptyText;
    container.appendChild(empty);
    return;
  }
  for (const item of items) {
    const row = document.createElement('div');
    row.className = 'diff-item ' + (kind === 'added' ? 'added-item' : 'removed-item');
    const left = document.createElement('span');
    left.textContent = item.key;
    const right = document.createElement('span');
    right.className = 'svc';
    right.textContent = service(item.port).toUpperCase();
    row.appendChild(left);
    row.appendChild(right);
    container.appendChild(row);
  }
}

function renderDiffResult() {
  const data = state.diffData;
  if (!data) return;
  $('diff-result').hidden = false;
  $('diff-empty').hidden = true;
  $('diff-headline').textContent = '基准（当前选中）：' + data.baseTitle + '　对比：' + data.compareTitle;
  $('diff-added').textContent = data.added.length;
  $('diff-removed').textContent = data.removed.length;
  $('diff-unchanged').textContent = data.unchanged;
  $('diff-added-count').textContent = data.added.length;
  $('diff-removed-count').textContent = data.removed.length;

  renderDiffList($('diff-added-list'), data.added, 'added', '两份记录在此项上完全一致（无新增开放端口）');
  renderDiffList($('diff-removed-list'), data.removed, 'removed', '两份记录在此项上完全一致（无消失端口）');
}

function exportDiffText() {
  const data = state.diffData;
  if (!data) {
    toast('请先执行一次对比。', 'warning');
    return;
  }
  const lines = [
    'FPS (FastPortScan) 扫描结果对比报告',
    '基准记录（当前选中）：' + data.baseTitle + ' [' + data.baseId + ']',
    '对比记录：' + data.compareTitle + ' [' + data.compareId + ']',
    '生成时间：' + new Date().toLocaleString(),
    '方向说明：新增 = 基准记录有而对比记录没有；消失 = 对比记录有而基准记录没有',
    '',
    '新增开放端口 (' + data.added.length + ')：'
  ];
  for (const item of data.added) lines.push('  + ' + item.key + (service(item.port) ? ' (' + service(item.port) + ')' : ''));
  lines.push('');
  lines.push('消失的端口 (' + data.removed.length + ')：');
  for (const item of data.removed) lines.push('  - ' + item.key + (service(item.port) ? ' (' + service(item.port) + ')' : ''));
  lines.push('');
  lines.push('未变化的开放端口数量：' + data.unchanged);

  downloadBlob(new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' }), 'fps-diff-' + shortId(data.baseId) + '-vs-' + shortId(data.compareId) + '.txt');
}

function closeExportMenu() {
  const menu = $('export-menu');
  if (menu) menu.hidden = true;
  const btn = $('export-caret');
  if (btn) btn.setAttribute('aria-expanded', 'false');
}

function closeCommandDialog() {
  const dlg = $('command-dialog');
  if (!dlg) return;
  if (typeof dlg.close === 'function' && dlg.open) dlg.close();
  else dlg.removeAttribute('open');
}

function setupActionMenusAndCommandDialog() {
  $('export-caret').addEventListener('click', (e) => {
    e.stopPropagation();
    closeRerunMenu();
    const menu = $('export-menu');
    const willOpen = menu.hidden;
    menu.hidden = !willOpen;
    $('export-caret').setAttribute('aria-expanded', willOpen ? 'true' : 'false');
  });
  document.addEventListener('click', (e) => {
    const group = $('export-group');
    if (group && !group.contains(e.target)) closeExportMenu();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeExportMenu();
  });

  $('command-open').addEventListener('click', () => {
    const dlg = $('command-dialog');
    if (typeof dlg.showModal === 'function') dlg.showModal();
    else dlg.setAttribute('open', '');
  });
  $('command-close').addEventListener('click', closeCommandDialog);
  const dlg = $('command-dialog');
  dlg.addEventListener('click', (e) => {
    if (e.target === dlg) {
      const rect = dlg.getBoundingClientRect();
      if (e.clientX < rect.left || e.clientX > rect.right || e.clientY < rect.top || e.clientY > rect.bottom) {
        closeCommandDialog();
      }
    }
  });
}

function setupDetailPanel() {
  setupInlineTitleEdit();

  $('detail-star').addEventListener('click', () => {
    if (state.selectedId) toggleRunStar(state.selectedId);
  });
  $('detail-rerun').addEventListener('click', () => rerunSelected());
  $('detail-cancel').addEventListener('click', cancelSelected);
  $('detail-load-params').addEventListener('click', () => {
    if (state.detail) fillFormFromDetail(state.detail);
  });
  $('detail-export-json').addEventListener('click', () => { closeExportMenu(); exportCurrentJSON(); });
  $('detail-export-csv').addEventListener('click', () => { closeExportMenu(); exportCurrentCSV(); });
  $('detail-copy-targets').addEventListener('click', () => { closeExportMenu(); copyOpenTargets(); });
  setupActionMenusAndCommandDialog();
  $('detail-delete').addEventListener('click', () => {
    if (state.selectedId) deleteRunById(state.selectedId);
  });

  document.querySelectorAll('.result-tab').forEach((btn) => {
    btn.addEventListener('click', () => switchResultTab(btn.dataset.tab));
  });

  $('host-search').addEventListener('input', () => renderHosts());
  $('filter-open').addEventListener('change', () => {
    renderHosts();
    if (!bool('filter-open') && state.detail && state.detail.params && state.detail.params.closed && !state.includeClosed) {
      loadClosedPorts();
    }
  });

  $('clear-log').addEventListener('click', () => {
    state.logs = [];
    state.renderedLogCount = 0;
    $('log-view').textContent = '';
    $('log-count').textContent = '0 条日志';
  });
  $('copy-command').addEventListener('click', () => copyText($('command-text').textContent, '命令行'));

  $('diff-target-select').addEventListener('change', onDiffTargetChange);
  $('diff-export').addEventListener('click', exportDiffText);
}

/* ---------- 清理记录对话框 ---------- */

function openCleanupDialog() {
  renderCleanupStats();
  const dlg = $('cleanup-dialog');
  if (typeof dlg.showModal === 'function') dlg.showModal();
  else dlg.setAttribute('open', '');
  fetchStats();
}

function closeCleanupDialog() {
  const dlg = $('cleanup-dialog');
  if (typeof dlg.close === 'function') dlg.close();
  else dlg.removeAttribute('open');
}

async function runCleanup(kind, btn) {
  if (kind === 'all' && !window.confirm('确定清空全部未星标记录吗？星标记录不受影响。')) return;
  const bodies = {
    '7d': { before_ms: Date.now() - 7 * 86400000 },
    '30d': { before_ms: Date.now() - 30 * 86400000 },
    all: { all_unstarred: true },
    default: {}
  };
  btn.disabled = true;
  try {
    const res = await api('/api/runs/cleanup', { method: 'POST', body: bodies[kind] || {} });
    toast('清理完成，共移除 ' + (res.removed || 0) + ' 条记录。', 'success');
    closeCleanupDialog();

    const selectedBefore = state.selectedId;
    await refreshRunsAndStats();
    if (selectedBefore) {
      try {
        await api('/api/runs/' + encodeURIComponent(selectedBefore) + '?include_closed=false');
      } catch (err) {
        if (err.status === 404) {
          closeStream();
          state.selectedId = null;
          state.detail = null;
          if (state.runs[0]) await selectRun(state.runs[0].id);
          else renderDetailEmpty();
        }
      }
    }
  } catch (err) {
    toast('清理失败：' + err.message, 'error');
  } finally {
    btn.disabled = false;
  }
}

function setupCleanup() {
  $('cleanup-open').addEventListener('click', openCleanupDialog);
  $('cleanup-close').addEventListener('click', closeCleanupDialog);
  const dlg = $('cleanup-dialog');
  dlg.addEventListener('click', (e) => {
    if (e.target === dlg) {
      const rect = dlg.getBoundingClientRect();
      if (e.clientX < rect.left || e.clientX > rect.right || e.clientY < rect.top || e.clientY > rect.bottom) {
        closeCleanupDialog();
      }
    }
  });
  document.querySelectorAll('[data-cleanup]').forEach((btn) => {
    btn.addEventListener('click', () => runCleanup(btn.dataset.cleanup, btn));
  });
}

/* ---------- 定时轮询与初始化 ---------- */

async function pollTick() {
  if (state.authLocked || state.polling) return;
  state.polling = true;
  try {
    const filterKey = currentFilterKey();
    await Promise.all([
      fetchRuns({ mode: 'silent', filterKey }),
      fetchStats()
    ]);
    // 如果选中任务处于活动态但 SSE 已断开，节流重连
    if (state.detail && (state.detail.status === 'queued' || state.detail.status === 'running') && !state.source) {
      if (Date.now() - state.lastStreamErrorAt > 8000) {
        openStream(state.detail.id);
      }
    }
  } finally {
    state.polling = false;
  }
}

async function init() {
  if (state.inited) return;
  state.inited = true;
  setupTheme();
  setupLayoutControls();
  setupRecordsPanel();
  setupForm();
  setupDetailPanel();
  setupCleanup();

  applyProxyState();
  syncSubPanels();
  syncFilterTabs();

  await Promise.all([loadMeta(), fetchStats(), fetchRuns({ mode: 'reset' })]);

  if (window.innerWidth < 900) {
    setMobileTab(state.runs.length > 0 ? 'records' : 'scan');
  }

  setInterval(pollTick, 2500);
  scheduleSilentUpdateCheck();
}

const SPEED_PRESETS = {
  standard: {
    batch_size: 4500, timeout_ms: 1500, tries: 1, adaptive: false,
    hint: '默认均衡参数；遇到防火墙丢包不回 RST 的慢主机（全端口约 22s），可切「公网提速」降到约 7s。'
  },
  fast: {
    batch_size: 10000, timeout_ms: 1000, tries: 1, adaptive: false,
    hint: '实测两台丢包型云主机全端口约 7.4s（提速 3 倍）且零漏报；已配合容器 conntrack 超时优化防本机丢包。'
  },
  lan: {
    batch_size: 16000, timeout_ms: 500, tries: 1, adaptive: false,
    hint: '适合低延迟内网/局域网；公网高延迟或丢包链路慎用短超时以免漏报。'
  },
  relaxed: {
    batch_size: 6000, timeout_ms: 2000, tries: 1, adaptive: false,
    hint: '适合跨地区高延迟或链路抖动较大的目标，超时更宽松，全端口耗时较长但更稳妥。'
  }
};

const PRESET_LABELS = { standard: '标准稳妥', fast: '公网提速', lan: '内网高速', relaxed: '高延迟宽松' };

function matchPresetKey() {
  const b = intDefault('batch-size', -1);
  const t = intDefault('timeout-ms', -1);
  const tries = intDefault('tries', 1);
  for (const key of Object.keys(SPEED_PRESETS)) {
    const p = SPEED_PRESETS[key];
    if (p.batch_size === b && p.timeout_ms === t && (p.tries || 1) === tries) return key;
  }
  return '';
}

function setSummaryTag(tagEl, mods) {
  if (!tagEl) return;
  tagEl.hidden = mods.length === 0;
  tagEl.textContent = mods.length ? mods.length + ' 项' : '';
  tagEl.title = mods.length ? '已调整的参数：' + mods.join('、') : '';
}

function updateFormSummaries() {
  const presetKey = matchPresetKey();
  const d = (state.meta && state.meta.defaults) || {};
  const speedMods = [];
  const speedText = $('summary-speed-text');
  if (presetKey) {
    if (speedText) speedText.textContent = PRESET_LABELS[presetKey] || presetKey;
  } else {
    if (speedText) speedText.textContent = '自定义 ' + text('batch-size') + '/' + text('timeout-ms');
    speedMods.push('批量/超时/重试');
  }
  if (intDefault('interval-ms', 0) !== 0) speedMods.push('端口间隔');
  if (bool('adaptive')) speedMods.push('自适应计时');
  if (bool('closed')) speedMods.push('采集关闭端口');
  if (text('exclude-ports').trim()) speedMods.push('排除端口');
  if (bool('udp')) speedMods.push('UDP 阶段');
  const defaultOrder = d.scan_order || 'serial';
  if (radioValue('scan_order', defaultOrder) !== defaultOrder) speedMods.push('扫描顺序');
  setSummaryTag($('mod-speed'), speedMods);

  const sm = text('scripts') || 'none';
  const scriptMods = [];
  const scriptsText = $('summary-scripts-text');
  if (sm === 'none') {
    if (scriptsText) scriptsText.textContent = '不运行脚本';
  } else {
    if (scriptsText) scriptsText.textContent = sm === 'custom' ? '自定义脚本' : 'default 脚本';
    if (sm === 'custom' && text('scripts-config').trim()) scriptMods.push('脚本配置路径');
    if (text('nse').trim()) scriptMods.push('NSE 筛选');
    if (text('nse-path').trim()) scriptMods.push('NSE 目录');
    if (intDefault('scripts-parallel', 4) !== (d.scripts_parallel || 4)) scriptMods.push('脚本并行数');
    if (intDefault('scripts-timeout', 0) !== (d.scripts_timeout || 0)) scriptMods.push('脚本超时');
    if (text('nse-args').trim()) scriptMods.push('NSE 参数');
  }
  setSummaryTag($('mod-scripts'), scriptMods);

  const advMods = [];
  if (text('proxy').trim()) advMods.push('SOCKS5 代理');
  if (text('ulimit').trim()) advMods.push('ulimit');
  if (text('stop-after').trim()) advMods.push('停止阈值');
  if (text('host-group').trim()) advMods.push('主机分组');
  if (text('resolver').trim()) advMods.push('DNS 解析器');
  if (text('exclude-addresses').trim()) advMods.push('排除地址');
  const advText = $('summary-adv-text');
  if (advText) advText.textContent = text('proxy').trim() ? '已配置代理' : '默认未配置';
  setSummaryTag($('mod-adv'), advMods);
}

function setupSpeedPresets() {
  const buttons = Array.from(document.querySelectorAll('.speed-preset-btn'));
  if (!buttons.length) return;
  const clearActive = () => buttons.forEach((b) => b.classList.remove('active'));
  buttons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const preset = SPEED_PRESETS[btn.dataset.preset];
      if (!preset) return;
      clearActive();
      btn.classList.add('active');
      const batch = $('batch-size');
      const timeout = $('timeout-ms');
      const tries = $('tries');
      const adaptive = $('adaptive');
      if (batch) batch.value = String(preset.batch_size);
      if (timeout) timeout.value = String(preset.timeout_ms);
      if (tries) tries.value = String(preset.tries);
      if (adaptive) adaptive.checked = preset.adaptive;
      for (const el of [batch, timeout, tries]) {
        if (el) { el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); }
      }
      if (adaptive) adaptive.dispatchEvent(new Event('change', { bubbles: true }));
      const connectRadio = document.querySelector('input[name="scan_type"][value="connect"]');
      if (connectRadio && !connectRadio.disabled) {
        connectRadio.checked = true;
        connectRadio.dispatchEvent(new Event('change', { bubbles: true }));
      }
      const hintEl = $('speed-preset-hint');
      if (hintEl) hintEl.textContent = preset.hint;
      updateFormSummaries();
    });
  });
  for (const id of ['batch-size', 'timeout-ms']) {
    const el = $(id);
    if (el) el.addEventListener('input', () => {
      const b = Number(el.value);
      const bMatch = Number($('batch-size') ? $('batch-size').value : 0);
      const tMatch = Number($('timeout-ms') ? $('timeout-ms').value : 0);
      const matched = Object.values(SPEED_PRESETS).some((p) => p.batch_size === bMatch && p.timeout_ms === tMatch);
      if (!matched) clearActive();
      void b;
      updateFormSummaries();
    });
  }
}

/* ---------- 登录认证与账号安全 ---------- */

function showLoginOverlay(opts) {
  const o = opts || {};
  $('login-subtitle').textContent = o.subtitle || '安全工作台 · 请输入访问密码';
  const errBox = $('login-error');
  if (o.error) {
    errBox.textContent = String(o.error);
    errBox.hidden = false;
  } else {
    errBox.textContent = '';
    errBox.hidden = true;
  }
  $('login-retry').hidden = !o.showRetry;
  $('login-overlay').hidden = false;
  document.body.classList.add('login-mode');
  if (o.focus !== false) {
    setTimeout(() => { try { $('login-password').focus(); } catch (e) { /* ignore */ } }, 30);
  }
}

function hideLoginOverlay() {
  $('login-overlay').hidden = true;
  $('login-error').hidden = true;
  $('login-retry').hidden = true;
  document.body.classList.remove('login-mode');
  state.authLocked = false;
}

function handleSessionExpired() {
  if (state.authLocked) return;
  state.authLocked = true;
  closeStream();
  closeAccountMenu();
  state.pwForced = false;
  // 原生 <dialog> 位于顶层渲染层（top layer），z-index 遮罩无法盖住，需先关闭所有已打开的对话框
  document.querySelectorAll('dialog[open]').forEach((dlg) => {
    if (typeof dlg.close === 'function') dlg.close();
    else dlg.removeAttribute('open');
  });
  showLoginOverlay({ subtitle: '会话已过期，请重新登录' });
}

async function fetchAuthStatus() {
  state.authLocked = true;
  try {
    const res = await fetch('/api/auth/status', { cache: 'no-store' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const data = await res.json();
    state.authEnabled = !!data.auth_enabled;
    $('account-group').hidden = !state.authEnabled;
    if (!state.authEnabled) closeAccountMenu();

    if (data.auth_enabled && !data.authenticated) {
      showLoginOverlay({});
      return;
    }
    hideLoginOverlay();
    await init();
    if (data.auth_enabled && data.must_change_password) openPasswordDialog(true);
  } catch (err) {
    state.authLocked = true;
    showLoginOverlay({
      subtitle: '安全工作台 · 请输入访问密码',
      error: '无法连接后端服务，点击重试',
      showRetry: true,
      focus: false
    });
  }
}

async function submitLogin(e) {
  e.preventDefault();
  if (state.loginSubmitting) return;
  const input = $('login-password');
  const password = input.value;
  const errBox = $('login-error');
  if (!password) {
    errBox.textContent = '请输入访问密码';
    errBox.hidden = false;
    input.focus();
    return;
  }

  state.loginSubmitting = true;
  const btn = $('login-submit');
  btn.disabled = true;
  btn.textContent = '验证中…';
  $('login-retry').hidden = true;
  errBox.hidden = true;

  try {
    const res = await api('/api/auth/login', {
      method: 'POST',
      body: { password }
    });
    const mustChange = !!(res && res.must_change_password);
    input.value = '';
    const alreadyInited = state.inited;
    hideLoginOverlay();
    if (alreadyInited) {
      location.reload();
      return;
    }
    await init();
    if (mustChange) openPasswordDialog(true);
  } catch (err) {
    let msg = (err && err.message) || '登录失败，请重试';
    if (err && err.status === 429 && err.data && err.data.retry_after_sec != null) {
      const sec = Number(err.data.retry_after_sec);
      if (Number.isFinite(sec) && msg.indexOf(String(sec)) === -1) {
        msg += '（剩余 ' + Math.max(0, Math.ceil(sec)) + ' 秒）';
      }
    }
    errBox.textContent = msg;
    errBox.hidden = false;
    input.value = '';
    input.focus();
  } finally {
    state.loginSubmitting = false;
    btn.disabled = false;
    btn.textContent = '登录';
  }
}

function closeAccountMenu() {
  const menu = $('account-menu');
  if (menu) menu.hidden = true;
  const btn = $('account-menu-btn');
  if (btn) btn.setAttribute('aria-expanded', 'false');
}

function openPasswordDialog(forced) {
  state.pwForced = !!forced;
  $('pw-title').textContent = forced ? '首次登录请修改初始密码' : '修改密码';
  $('pw-forced-banner').hidden = !forced;
  $('pw-close').hidden = !!forced;
  $('pw-cancel').hidden = !!forced;
  $('pw-error').hidden = true;
  $('pw-error').textContent = '';
  for (const id of ['pw-current', 'pw-new', 'pw-confirm']) $(id).value = '';
  const dlg = $('password-dialog');
  if (!dlg.open) {
    if (typeof dlg.showModal === 'function') dlg.showModal();
    else dlg.setAttribute('open', '');
  }
  setTimeout(() => { try { $('pw-current').focus(); } catch (e) { /* ignore */ } }, 30);
}

function closePasswordDialog() {
  const dlg = $('password-dialog');
  if (typeof dlg.close === 'function' && dlg.open) dlg.close();
  else dlg.removeAttribute('open');
}

async function submitPasswordChange(e) {
  e.preventDefault();
  const errBox = $('pw-error');
  const showErr = (msg) => {
    errBox.textContent = String(msg || '密码修改失败');
    errBox.hidden = false;
  };
  errBox.hidden = true;

  const currentPassword = $('pw-current').value;
  const newPassword = $('pw-new').value;
  const confirmPassword = $('pw-confirm').value;
  if (newPassword !== confirmPassword) {
    showErr('两次输入的新密码不一致');
    return;
  }
  if (newPassword.length < 10) {
    showErr('新密码长度至少为 10 位');
    return;
  }

  const btn = $('pw-submit');
  btn.disabled = true;
  btn.textContent = '提交中…';
  try {
    await api('/api/auth/password', {
      method: 'POST',
      body: { current_password: currentPassword, new_password: newPassword }
    });
    state.pwForced = false;
    closePasswordDialog();
    for (const id of ['pw-current', 'pw-new', 'pw-confirm']) $(id).value = '';
    toast('密码已更新', 'success');
  } catch (err) {
    if (err && err.status === 401) {
      state.pwForced = false;
      closePasswordDialog();
      handleSessionExpired();
    } else {
      showErr((err && err.message) || '密码修改失败，请重试');
    }
  } finally {
    btn.disabled = false;
    btn.textContent = '确认修改';
  }
}

/* ---------- 在线更新 ---------- */

function currentUpdateCmd() {
  return state.updateCmdPlatform === 'windows' ? 'python update-fps.py --yes' : 'python3 update-fps.py --yes';
}

function syncUpdateCmdUI() {
  $('up-cmd-text').textContent = currentUpdateCmd();
  $('up-cmd-platform').textContent = state.updateCmdPlatform === 'windows' ? '切换为 Linux 命令' : '切换为 Windows 命令';
}

function applyUpdateBadge(data) {
  const btn = $('update-btn');
  const label = $('update-label');
  if (data && !data.error && data.update_available === true) {
    btn.classList.add('has-update');
    label.textContent = '有更新';
    const ahead = data.ahead_by != null ? '（领先 ' + Number(data.ahead_by) + ' 个提交）' : '';
    btn.title = '发现新版本' + ahead + '，点击查看更新说明';
  } else {
    btn.classList.remove('has-update');
    label.textContent = '更新';
    btn.title = data && !data.error ? '当前已是最新，点击查看版本详情' : '检查版本更新';
  }
}

function renderUpdateDialog(data) {
  const d = data || {};
  const ver = d.current_version || '—';
  const sha = d.current_sha || '';
  $('up-current').textContent = sha ? ver + '（构建 SHA: ' + String(sha) + '）' : String(ver);

  const latestShort = d.latest_short_sha || d.latest_sha || '—';
  const latestMsg = d.latest_message ? ' · ' + String(d.latest_message) : '';
  $('up-latest').textContent = String(latestShort) + latestMsg;

  let checkedText = '—';
  if (d.checked_at_unix) {
    try {
      checkedText = new Date(Number(d.checked_at_unix) * 1000).toLocaleString('zh-CN', { hour12: false });
    } catch (err) {
      checkedText = '—';
    }
  }
  checkedText += d.cached ? '（缓存结果）' : '（实时查询）';
  $('up-checked-at').textContent = checkedText;

  const badge = $('up-status-badge');
  if (d.error) {
    badge.className = 'up-badge up-badge-err';
    badge.textContent = '检查异常';
  } else if (d.update_available) {
    badge.className = 'up-badge up-badge-new';
    badge.textContent = '发现新版本' + (d.ahead_by != null ? '（领先 ' + Number(d.ahead_by) + ' 个提交）' : '');
  } else {
    badge.className = 'up-badge up-badge-ok';
    badge.textContent = '已是最新';
  }

  const errBox = $('up-error');
  if (d.error) {
    errBox.textContent = String(d.error);
    errBox.hidden = false;
  } else {
    errBox.textContent = '';
    errBox.hidden = true;
  }

  const list = $('up-commits');
  list.textContent = '';
  const commits = (d.update_available && Array.isArray(d.recent_commits)) ? d.recent_commits : [];
  $('up-commits-wrap').hidden = commits.length === 0;
  for (const item of commits) {
    const c = item || {};
    const li = document.createElement('li');
    const shaEl = document.createElement('span');
    shaEl.className = 'up-commit-sha';
    shaEl.textContent = c.sha ? String(c.sha) : '';
    const msgEl = document.createElement('span');
    msgEl.className = 'up-commit-msg';
    msgEl.textContent = c.message ? String(c.message) : '';
    li.appendChild(shaEl);
    li.appendChild(msgEl);
    list.appendChild(li);
  }

  const link = $('up-compare-link');
  if (!d.error && typeof d.compare_url === 'string' && d.compare_url.startsWith('https://github.com/')) {
    link.href = d.compare_url;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.hidden = false;
  } else {
    link.hidden = true;
    link.removeAttribute('href');
  }
}

async function runUpdateCheck(force) {
  const refreshBtn = $('update-refresh');
  const refreshLabel = $('update-refresh-label');
  refreshBtn.disabled = true;
  refreshLabel.textContent = '检查中…';
  try {
    const data = await api('/api/update/check' + (force ? '?force=1' : ''));
    renderUpdateDialog(data);
    applyUpdateBadge(data);
  } catch (err) {
    if (!err || err.status !== 401) {
      const badge = $('up-status-badge');
      badge.className = 'up-badge up-badge-err';
      badge.textContent = '检查异常';
      const errBox = $('up-error');
      errBox.textContent = '检查更新失败：' + ((err && err.message) || '网络错误');
      errBox.hidden = false;
    }
  } finally {
    refreshBtn.disabled = false;
    refreshLabel.textContent = '立即重新检查';
  }
}

function scheduleSilentUpdateCheck() {
  if (state.updateTimerScheduled) return;
  state.updateTimerScheduled = true;
  setTimeout(async () => {
    if (state.authLocked) return;
    try {
      const data = await api('/api/update/check');
      if (data && !data.error) applyUpdateBadge(data);
    } catch (err) {
      /* 内网/离线环境下静默忽略更新检查失败 */
    }
  }, 3000);
}

function setupAuthAndUpdateUI() {
  $('login-form').addEventListener('submit', submitLogin);
  $('login-retry').addEventListener('click', () => {
    $('login-error').hidden = true;
    fetchAuthStatus();
  });
  $('login-pw-toggle').addEventListener('click', () => {
    const input = $('login-password');
    const nextType = input.type === 'password' ? 'text' : 'password';
    input.type = nextType;
    $('login-pw-toggle').setAttribute('aria-pressed', nextType === 'text' ? 'true' : 'false');
    input.focus();
  });

  $('account-menu-btn').addEventListener('click', (e) => {
    e.stopPropagation();
    const menu = $('account-menu');
    const willOpen = menu.hidden;
    menu.hidden = !willOpen;
    $('account-menu-btn').setAttribute('aria-expanded', willOpen ? 'true' : 'false');
  });
  document.addEventListener('click', (e) => {
    const group = $('account-group');
    if (group && !group.contains(e.target)) closeAccountMenu();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeAccountMenu();
  });

  $('account-change-pw').addEventListener('click', () => {
    closeAccountMenu();
    openPasswordDialog(false);
  });
  $('account-logout').addEventListener('click', async () => {
    closeAccountMenu();
    try {
      await api('/api/auth/logout', { method: 'POST' });
    } catch (err) {
      /* 即使会话已失效也回到登录页 */
    }
    location.reload();
  });

  const pwDialog = $('password-dialog');
  $('pw-close').addEventListener('click', closePasswordDialog);
  $('pw-cancel').addEventListener('click', closePasswordDialog);
  pwDialog.addEventListener('cancel', (e) => {
    if (state.pwForced) e.preventDefault();
  });
  pwDialog.addEventListener('close', () => {
    state.pwForced = false;
  });
  $('password-form').addEventListener('submit', submitPasswordChange);

  $('update-btn').addEventListener('click', () => {
    const dlg = $('update-dialog');
    if (!dlg.open) {
      if (typeof dlg.showModal === 'function') dlg.showModal();
      else dlg.setAttribute('open', '');
    }
    syncUpdateCmdUI();
    runUpdateCheck(false);
  });
  $('update-close').addEventListener('click', () => {
    const dlg = $('update-dialog');
    if (typeof dlg.close === 'function' && dlg.open) dlg.close();
    else dlg.removeAttribute('open');
  });
  $('update-refresh').addEventListener('click', () => { runUpdateCheck(true); });
  $('update-copy-cmd').addEventListener('click', () => { copyText(currentUpdateCmd(), '更新命令'); });
  $('up-cmd-platform').addEventListener('click', () => {
    state.updateCmdPlatform = state.updateCmdPlatform === 'windows' ? 'linux' : 'windows';
    syncUpdateCmdUI();
  });
}

async function boot() {
  setupTheme();
  setupAuthAndUpdateUI();
  await fetchAuthStatus();
}

setupSpeedPresets();
setupRerunSplit();
boot();
