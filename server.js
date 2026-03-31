const fs = require('fs');
const path = require('path');
const os = require('os');
const http = require('http');
const https = require('https');
const net = require('net');
const tls = require('tls');
const { spawn, spawnSync } = require('child_process');
const { URL } = require('url');

const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const CONFIG_PATH = path.join(ROOT, 'config.json');
const DEFAULT_CONFIG_PATH = path.join(ROOT, 'config.example.json');
const DATA_DIR = path.join(ROOT, 'data');
const HISTORY_PATH = path.join(DATA_DIR, 'history.json');
const HISTORY_WINDOWS = {
  hour: { label: '1h', rangeMs: 60 * 60 * 1000, bucketMs: 5 * 60 * 1000, bucketCount: 12 },
  day: { label: '24h', rangeMs: 24 * 60 * 60 * 1000, bucketMs: 60 * 60 * 1000, bucketCount: 24 },
  week: { label: '7d', rangeMs: 7 * 24 * 60 * 60 * 1000, bucketMs: 24 * 60 * 60 * 1000, bucketCount: 7 },
  month: { label: '1m', rangeMs: 30 * 24 * 60 * 60 * 1000, bucketMs: 24 * 60 * 60 * 1000, bucketCount: 30 }
};
const HISTORY_RETENTION_MS = HISTORY_WINDOWS.month.rangeMs;
const HTTP_AGENT = new https.Agent({ rejectUnauthorized: false });
const PROBE_TARGETS = {
  gstatic: {
    key: 'gstatic',
    label: 'Google 204',
    url: 'https://www.gstatic.com/generate_204',
    validStatusCodes: [204, 200]
  },
  cloudflare: {
    key: 'cloudflare',
    label: 'Cloudflare 204',
    url: 'https://cp.cloudflare.com/generate_204',
    validStatusCodes: [204, 200]
  },
  microsoft: {
    key: 'microsoft',
    label: 'Microsoft NCSI',
    url: 'http://www.msftconnecttest.com/connecttest.txt',
    validStatusCodes: [200, 204, 301, 302]
  }
};
const SUPPORTED_REAL_LINK_PROTOCOLS = new Set(['vmess', 'vless', 'trojan', 'ss']);

const APP_STATE = {
  config: null,
  nodes: [],
  history: {},
  lastRunAt: null,
  nextRunAt: null,
  timer: null,
  running: false,
  lastError: null,
  singboxAvailable: false
};

const DEFAULT_FILTER_RULES = [
  '过期时间',
  '剩余流量',
  '网站地址',
  '官网',
  '备用网址',
  '客服',
  '套餐到期',
  '流量',
  '到期时间'
];

function normalizeProbeTarget(value) {
  const key = String(value || 'gstatic').trim().toLowerCase();
  return PROBE_TARGETS[key] ? key : 'gstatic';
}

function getProbeTargetConfig(key) {
  return PROBE_TARGETS[normalizeProbeTarget(key)];
}

function readConfig() {
  const sourcePath = fs.existsSync(CONFIG_PATH) ? CONFIG_PATH : DEFAULT_CONFIG_PATH;
  const raw = fs.readFileSync(sourcePath, 'utf8').replace(/^\uFEFF/, '');
  const parsed = JSON.parse(raw);
  const subscriptionUrl = String(parsed.subscriptionUrl || '').trim();
  const isPlaceholder = !subscriptionUrl || subscriptionUrl.includes('example.com/your-subscription');

  const rawSubscriptionUrls = Array.isArray(parsed.subscriptionUrls)
    ? parsed.subscriptionUrls
    : String(parsed.subscriptionUrl || '').split(/[\r\n,;|]+/);
  const subscriptionUrls = rawSubscriptionUrls.map((item) => String(item || '').trim()).filter(Boolean);
  const normalizedSubscriptions = subscriptionUrls.filter((item) => !item.includes('example.com/your-subscription'));

  return {
    listenHost: parsed.listenHost || '0.0.0.0',
    listenPort: Number(parsed.listenPort || 3000),
    refreshIntervalSeconds: Math.max(15, Number(parsed.refreshIntervalSeconds || 60)),
    timeoutMs: Math.max(1000, Number(parsed.timeoutMs || 5000)),
    concurrency: Math.max(1, Number(parsed.concurrency || 10)),
    probeTarget: normalizeProbeTarget(parsed.probeTarget),
    realLinkTestEnabled: Boolean(parsed.realLinkTestEnabled),
    singboxBinary: String(parsed.singboxBinary || 'sing-box').trim() || 'sing-box',
    subscriptionUrl: isPlaceholder ? '' : subscriptionUrl,
    subscriptionUrls: normalizedSubscriptions,
    manualLinks: Array.isArray(parsed.manualLinks) ? parsed.manualLinks : [],
    filterRules: Array.isArray(parsed.filterRules)
      ? parsed.filterRules.map((item) => String(item || '').trim()).filter(Boolean)
      : [...DEFAULT_FILTER_RULES]
  };
}

function serializeConfig(config) {
  const subscriptionUrls = Array.isArray(config.subscriptionUrls)
    ? config.subscriptionUrls.map((item) => String(item || '').trim()).filter(Boolean)
    : String(config.subscriptionUrl || '').split(/[\r\n,;|]+/).map((item) => item.trim()).filter(Boolean);
  return {
    listenHost: config.listenHost || '0.0.0.0',
    listenPort: Number(config.listenPort || 3000),
    refreshIntervalSeconds: Math.max(15, Number(config.refreshIntervalSeconds || 60)),
    timeoutMs: Math.max(1000, Number(config.timeoutMs || 5000)),
    concurrency: Math.max(1, Number(config.concurrency || 10)),
    probeTarget: normalizeProbeTarget(config.probeTarget),
    realLinkTestEnabled: Boolean(config.realLinkTestEnabled),
    singboxBinary: String(config.singboxBinary || 'sing-box').trim() || 'sing-box',
    subscriptionUrl: subscriptionUrls.join('\n'),
    subscriptionUrls,
    manualLinks: Array.isArray(config.manualLinks) ? config.manualLinks : [],
    filterRules: Array.isArray(config.filterRules)
      ? config.filterRules.map((item) => String(item || '').trim()).filter(Boolean)
      : [...DEFAULT_FILTER_RULES]
  };
}

function detectSingbox(binary) {
  try {
    const result = spawnSync(binary, ['version'], { encoding: 'utf8', timeout: 3000 });
    return result.status === 0;
  } catch (error) {
    return false;
  }
}

function saveConfig(config) {
  const normalized = serializeConfig(config);
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(normalized, null, 2), 'utf8');
  return normalized;
}

function makeId(input) {
  let hash = 0;
  const text = String(input || '');
  for (let i = 0; i < text.length; i += 1) {
    hash = ((hash << 5) - hash + text.charCodeAt(i)) | 0;
  }
  return `node-${Math.abs(hash)}`;
}

function decodeBase64(input) {
  const normalized = String(input || '').trim().replace(/-/g, '+').replace(/_/g, '/');
  const padding = normalized.length % 4;
  const withPadding = padding ? normalized + '='.repeat(4 - padding) : normalized;
  return Buffer.from(withPadding, 'base64').toString('utf8');
}

function splitCsv(value) {
  return String(value || '')
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
}

function buildTransportHeaders(host, headerType) {
  const normalizedHost = String(host || '').trim();
  const normalizedHeaderType = String(headerType || '').trim().toLowerCase();
  if (normalizedHeaderType === 'none' || !normalizedHost) return undefined;
  return { Host: normalizedHost };
}
function parseLink(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return null;

  try {
    if (trimmed.startsWith('vmess://')) return parseVmess(trimmed);
    if (trimmed.startsWith('vless://')) return parseUrlProtocol(trimmed, 'vless');
    if (trimmed.startsWith('trojan://')) return parseUrlProtocol(trimmed, 'trojan');
    if (trimmed.startsWith('ss://')) return parseSS(trimmed);
    if (trimmed.startsWith('ssr://')) return parseSSR(trimmed);
    if (trimmed.startsWith('hysteria2://') || trimmed.startsWith('hy2://')) return parseUrlProtocol(trimmed.replace('hy2://', 'hysteria2://'), 'hy2');
    if (trimmed.startsWith('hysteria://')) return parseUrlProtocol(trimmed, 'hy');
  } catch (error) {
    return null;
  }

  return null;
}

function parseVmess(raw) {
  const payload = JSON.parse(decodeBase64(raw.slice(8)));
  const netType = String(payload.net || payload.type || 'tcp').toLowerCase();
  const tlsMode = String(payload.tls || '').toLowerCase();
  const details = {
    uuid: String(payload.id || '').trim(),
    alterId: Number(payload.aid || payload.alterId || 0),
    cipher: String(payload.scy || payload.security || 'auto').trim() || 'auto',
    tls: {
      enabled: ['tls', 'xtls', 'reality'].includes(tlsMode),
      insecure: String(payload.allowInsecure || '0') === '1',
      serverName: String(payload.sni || payload.host || '').trim(),
      alpn: splitCsv(payload.alpn),
      utlsFingerprint: String(payload.fp || '').trim(),
      reality: tlsMode === 'reality'
        ? {
            enabled: true,
            publicKey: String(payload.pbk || '').trim(),
            shortId: String(payload.sid || '').trim()
          }
        : null
    },
    transport: {
      type: netType,
      host: String(payload.host || '').trim(),
      path: String(payload.path || '').trim(),
      serviceName: String(payload.serviceName || payload.path || '').trim(),
      headers: payload.host ? { Host: String(payload.host).trim() } : undefined,
      maxEarlyData: Number(payload.ed || 0),
      earlyDataHeaderName: String(payload.eh || '').trim()
    }
  };

  return normalizeNode({
    name: payload.ps || payload.add,
    protocol: 'vmess',
    server: payload.add,
    port: payload.port,
    network: netType,
    security: payload.tls || payload.scy || '',
    details
  }, raw);
}

function parseUrlProtocol(raw, protocol) {
  const scheme = protocol === 'hy2' ? 'hysteria2' : protocol === 'hy' ? 'hysteria' : protocol;
  const url = new URL(raw.replace(`${scheme}://`, 'https://'));
  const transportType = String(url.searchParams.get('type') || (protocol === 'hy2' || protocol === 'hy' ? 'udp' : 'tcp')).toLowerCase();
  const security = String(url.searchParams.get('security') || (protocol === 'trojan' ? 'tls' : '')).toLowerCase();
  const details = {
    username: decodeURIComponent(url.username || ''),
    password: decodeURIComponent(url.password || ''),
    flow: String(url.searchParams.get('flow') || '').trim(),
    packetEncoding: String(url.searchParams.get('packetEncoding') || url.searchParams.get('packet_encoding') || '').trim(),
    tls: {
      enabled: ['tls', 'xtls', 'reality'].includes(security) || protocol === 'trojan',
      insecure: String(url.searchParams.get('allowInsecure') || '0') === '1',
      serverName: String(url.searchParams.get('sni') || url.searchParams.get('host') || '').trim(),
      alpn: splitCsv(url.searchParams.get('alpn')),
      utlsFingerprint: String(url.searchParams.get('fp') || '').trim(),
      reality: security === 'reality'
        ? {
            enabled: true,
            publicKey: String(url.searchParams.get('pbk') || '').trim(),
            shortId: String(url.searchParams.get('sid') || '').trim()
          }
        : null
    },
    transport: {
      type: transportType,
      host: String(url.searchParams.get('host') || '').trim(),
      path: decodeURIComponent(String(url.searchParams.get('path') || '').trim()),
      serviceName: String(url.searchParams.get('serviceName') || url.searchParams.get('service_name') || '').trim(),
      headers: buildTransportHeaders(url.searchParams.get('host'), url.searchParams.get('headerType')),
      maxEarlyData: Number(url.searchParams.get('ed') || 0),
      earlyDataHeaderName: String(url.searchParams.get('eh') || '').trim()
    }
  };

  return normalizeNode({
    name: decodeURIComponent(url.hash.slice(1)) || url.hostname,
    protocol,
    server: url.hostname,
    port: url.port || 443,
    network: transportType,
    security,
    details
  }, raw);
}

function maybeDecodeSSUserInfo(input) {
  try {
    return decodeBase64(input);
  } catch (error) {
    return input;
  }
}

function parseSS(raw) {
  let rest = raw.slice(5);
  let name = '';
  if (rest.includes('#')) {
    const parts = rest.split('#');
    rest = parts[0];
    name = decodeURIComponent(parts.slice(1).join('#'));
  }

  let query = '';
  if (rest.includes('?')) {
    const parts = rest.split('?');
    rest = parts[0];
    query = parts.slice(1).join('?');
  }

  let decoded = rest;
  if (!rest.includes('@')) {
    decoded = decodeBase64(rest);
  } else {
    const atIndex = rest.lastIndexOf('@');
    const userInfo = rest.slice(0, atIndex);
    const hostPort = rest.slice(atIndex + 1);
    decoded = `${maybeDecodeSSUserInfo(userInfo)}@${hostPort}`;
  }

  const atIndex = decoded.lastIndexOf('@');
  if (atIndex < 0) return null;
  const methodPassword = decoded.slice(0, atIndex);
  const hostPort = decoded.slice(atIndex + 1);
  const colon = hostPort.lastIndexOf(':');
  const methodColon = methodPassword.indexOf(':');
  if (colon < 0 || methodColon < 0) return null;

  const params = new URLSearchParams(query);
  const details = {
    method: methodPassword.slice(0, methodColon),
    password: methodPassword.slice(methodColon + 1),
    plugin: String(params.get('plugin') || '').trim(),
    pluginOpts: String(params.get('plugin_opts') || '').trim()
  };

  return normalizeNode({
    name: name || hostPort.slice(0, colon),
    protocol: 'ss',
    server: hostPort.slice(0, colon),
    port: hostPort.slice(colon + 1),
    network: 'tcp',
    details
  }, raw);
}

function parseSSR(raw) {
  const decoded = decodeBase64(raw.slice(6));
  const parts = decoded.split(':');
  const server = parts[0];
  const port = parts[1];
  const query = decoded.split('?')[1] || '';
  const params = new URLSearchParams(query);
  const remarks = params.get('remarks');
  let name = server;
  if (remarks) {
    try {
      name = decodeBase64(remarks);
    } catch (error) {
      name = server;
    }
  }

  return normalizeNode({
    name,
    protocol: 'ssr',
    server,
    port,
    network: 'tcp',
    details: {}
  }, raw);
}

function supportsRealLink(protocol, network, details) {
  if (!SUPPORTED_REAL_LINK_PROTOCOLS.has(protocol)) return false;
  const transport = details && details.transport ? String(details.transport.type || network || 'tcp').toLowerCase() : String(network || 'tcp').toLowerCase();
  if (!['tcp', 'ws', 'grpc', 'http', 'httpupgrade'].includes(transport)) return false;
  if (details && details.tls && details.tls.reality && details.tls.reality.enabled) {
    return Boolean(details.tls.reality.publicKey);
  }
  return true;
}

function normalizeNode(node, raw) {
  const server = String(node.server || '').trim();
  const port = Number(node.port || 0);
  if (!server || !port) return null;

  const protocol = String(node.protocol || 'unknown').toLowerCase();
  const transport = String(node.network || (protocol === 'hy2' || protocol === 'hy' ? 'udp' : 'tcp')).toLowerCase();
  const security = String(node.security || '').toLowerCase();
  const displayName = cleanNodeName(String(node.name || server).trim());
  const probeType = transport === 'udp' ? 'udp' : (security.includes('tls') || protocol === 'trojan' ? 'tls' : 'tcp');
  const details = node.details && typeof node.details === 'object' ? node.details : {};
  const realLinkSupported = supportsRealLink(protocol, transport, details);

  return {
    id: makeId(raw || `${protocol}:${server}:${port}`),
    name: displayName,
    protocol,
    server,
    port,
    network: transport,
    security,
    probeType,
    details,
    realLinkSupported,
    raw,
    latency: null,
    status: 'unknown',
    message: '等待检测',
    checkedAt: null
  };
}

function cleanNodeName(name) {
  return String(name || '')
    .replace(/\s+/g, ' ')
    .replace(/[|｜]+/g, ' ')
    .replace(/^[\s\-–—_:：]+|[\s\-–—_:：]+$/g, '')
    .trim();
}

function shouldFilterNode(node, rules) {
  const haystack = `${node.name} ${node.server} ${node.raw}`.toLowerCase();
  for (const rule of rules) {
    const text = String(rule || '').trim();
    if (!text) continue;
    if (text.startsWith('regex:')) {
      try {
        const regex = new RegExp(text.slice(6), 'i');
        if (regex.test(haystack)) return true;
      } catch (error) {
        continue;
      }
      continue;
    }

    if (haystack.includes(text.toLowerCase())) return true;
  }

  return false;
}
function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function loadHistory() {
  ensureDataDir();
  if (!fs.existsSync(HISTORY_PATH)) {
    APP_STATE.history = {};
    return;
  }

  try {
    const raw = fs.readFileSync(HISTORY_PATH, 'utf8').replace(/^\uFEFF/, '');
    const parsed = JSON.parse(raw);
    APP_STATE.history = parsed && typeof parsed === 'object' ? parsed : {};
  } catch (error) {
    APP_STATE.history = {};
    APP_STATE.lastError = `历史记录读取失败: ${error.message}`;
  }
}

function saveHistory() {
  ensureDataDir();
  fs.writeFileSync(HISTORY_PATH, JSON.stringify(APP_STATE.history, null, 2), 'utf8');
}

function isAvailableStatus(status) {
  return status === 'online' || status === 'degraded' || status === 'slow';
}

function addHistoryEntry(node) {
  const now = Date.now();
  const entry = {
    ts: node.checkedAt || new Date(now).toISOString(),
    status: node.status,
    latency: typeof node.latency === 'number' ? node.latency : null
  };

  const list = Array.isArray(APP_STATE.history[node.id]) ? APP_STATE.history[node.id] : [];
  list.push(entry);
  APP_STATE.history[node.id] = list.filter((item) => {
    const ts = new Date(item.ts).getTime();
    return Number.isFinite(ts) && now - ts <= HISTORY_RETENTION_MS;
  });
}

function buildWindowSummary(entries, windowConfig) {
  const now = Date.now();
  const start = now - windowConfig.rangeMs;
  const buckets = Array.from({ length: windowConfig.bucketCount }, (_, index) => ({
    key: index,
    up: 0,
    down: 0,
    avgLatency: null,
    total: 0,
    available: 0
  }));
  const latencySums = Array.from({ length: windowConfig.bucketCount }, () => 0);

  for (const entry of entries) {
    const ts = new Date(entry.ts).getTime();
    if (!Number.isFinite(ts) || ts < start || ts > now) continue;

    const offset = Math.floor((ts - start) / windowConfig.bucketMs);
    const bucketIndex = Math.min(windowConfig.bucketCount - 1, Math.max(0, offset));
    const bucket = buckets[bucketIndex];
    bucket.total += 1;

    if (isAvailableStatus(entry.status)) {
      bucket.up += 1;
      bucket.available += 1;
    } else {
      bucket.down += 1;
    }

    if (typeof entry.latency === 'number') {
      latencySums[bucketIndex] += entry.latency;
    }
  }

  for (let i = 0; i < buckets.length; i += 1) {
    const bucket = buckets[i];
    bucket.avgLatency = bucket.available ? Math.round(latencySums[i] / bucket.available) : null;
    bucket.ratio = bucket.total ? Math.round((bucket.available / bucket.total) * 100) : null;
  }

  const totalChecks = buckets.reduce((sum, bucket) => sum + bucket.total, 0);
  const totalAvailable = buckets.reduce((sum, bucket) => sum + bucket.available, 0);

  return {
    label: windowConfig.label,
    availability: totalChecks ? Number(((totalAvailable / totalChecks) * 100).toFixed(1)) : null,
    checks: totalChecks,
    bars: buckets.map((bucket) => bucket.ratio)
  };
}

function buildNodeHistory(node) {
  const entries = Array.isArray(APP_STATE.history[node.id]) ? APP_STATE.history[node.id] : [];
  return {
    hour: buildWindowSummary(entries, HISTORY_WINDOWS.hour),
    day: buildWindowSummary(entries, HISTORY_WINDOWS.day),
    week: buildWindowSummary(entries, HISTORY_WINDOWS.week),
    month: buildWindowSummary(entries, HISTORY_WINDOWS.month)
  };
}

async function fetchSubscriptionText(url) {
  const target = new URL(url);
  const client = target.protocol === 'http:' ? http : https;

  return new Promise((resolve, reject) => {
    const req = client.get(target, { agent: target.protocol === 'https:' ? HTTP_AGENT : undefined }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        resolve(fetchSubscriptionText(res.headers.location));
        res.resume();
        return;
      }

      if (res.statusCode !== 200) {
        reject(new Error(`订阅请求失败: HTTP ${res.statusCode}`));
        res.resume();
        return;
      }

      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    });

    req.on('error', reject);
    req.setTimeout(10000, () => req.destroy(new Error('订阅请求超时')));
  });
}

async function loadConfiguredNodes() {
  const links = [];
  const subscriptionUrls = Array.isArray(APP_STATE.config.subscriptionUrls)
    ? APP_STATE.config.subscriptionUrls
    : [];

  for (const subscriptionUrl of subscriptionUrls) {
    const text = await fetchSubscriptionText(subscriptionUrl);
    const compact = text.replace(/\s+/g, '');
    let candidates = [];

    try {
      candidates = decodeBase64(compact).split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    } catch (error) {
      candidates = text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    }

    links.push(...candidates);
  }

  links.push(...APP_STATE.config.manualLinks.map((line) => String(line || '').trim()).filter(Boolean));

  const seen = new Map();
  for (const raw of links) {
    const parsed = parseLink(raw);
    if (!parsed) continue;
    if (shouldFilterNode(parsed, APP_STATE.config.filterRules || [])) continue;
    const dedupeKey = `${parsed.protocol}:${parsed.server}:${parsed.port}:${parsed.name.toLowerCase()}`;
    if (!seen.has(dedupeKey)) seen.set(dedupeKey, parsed);
  }

  APP_STATE.nodes = Array.from(seen.values()).sort((a, b) => a.name.localeCompare(b.name, 'zh-CN'));
}

function tcpProbe(node, timeoutMs) {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = new net.Socket();
    let settled = false;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(result);
    };

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish({ ok: true, latency: Date.now() - start, message: 'TCP 可连接' }));
    socket.once('timeout', () => finish({ ok: false, latency: null, message: 'TCP 超时' }));
    socket.once('error', (error) => finish({ ok: false, latency: null, message: error.code || error.message || 'TCP 失败' }));
    socket.connect(node.port, node.server);
  });
}

function tlsProbe(node, timeoutMs) {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = tls.connect({
      host: node.server,
      port: node.port,
      servername: node.server,
      rejectUnauthorized: false
    });
    let settled = false;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(result);
    };

    socket.setTimeout(timeoutMs);
    socket.once('secureConnect', () => finish({ ok: true, latency: Date.now() - start, message: 'TLS 握手成功' }));
    socket.once('timeout', () => finish({ ok: false, latency: null, message: 'TLS 超时' }));
    socket.once('error', (error) => finish({ ok: false, latency: null, message: error.code || error.message || 'TLS 失败' }));
  });
}

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.unref();
    probe.on('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const address = probe.address();
      const port = address && typeof address === 'object' ? address.port : null;
      probe.close((error) => {
        if (error) reject(error);
        else resolve(port);
      });
    });
  });
}

async function waitForTcpPort(port, timeoutMs, child) {
  const startedAt = Date.now();
  return new Promise((resolve, reject) => {
    let settled = false;

    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearInterval(timer);
      clearTimeout(expire);
      fn(value);
    };

    const tryConnect = () => {
      if (child && child.exitCode !== null) {
        finish(reject, new Error('sing-box 提前退出'));
        return;
      }

      const socket = net.connect({ host: '127.0.0.1', port });
      socket.once('connect', () => {
        socket.destroy();
        finish(resolve, true);
      });
      socket.once('error', () => socket.destroy());
    };

    const timer = setInterval(tryConnect, 120);
    const expire = setTimeout(() => finish(reject, new Error(`等待本地代理端口超时 (${Date.now() - startedAt}ms)`)), timeoutMs);
    tryConnect();
  });
}
function buildTlsOptions(tlsDetails, fallbackServerName) {
  if (!tlsDetails || !tlsDetails.enabled) return null;
  const tlsConfig = {
    enabled: true,
    insecure: Boolean(tlsDetails.insecure)
  };

  const serverName = String(tlsDetails.serverName || fallbackServerName || '').trim();
  if (serverName) tlsConfig.server_name = serverName;
  if (Array.isArray(tlsDetails.alpn) && tlsDetails.alpn.length) tlsConfig.alpn = tlsDetails.alpn;
  if (tlsDetails.utlsFingerprint) {
    tlsConfig.utls = { enabled: true, fingerprint: tlsDetails.utlsFingerprint };
  }
  if (tlsDetails.reality && tlsDetails.reality.enabled && tlsDetails.reality.publicKey) {
    tlsConfig.reality = { enabled: true, public_key: tlsDetails.reality.publicKey };
    if (tlsDetails.reality.shortId) tlsConfig.reality.short_id = tlsDetails.reality.shortId;
  }

  return tlsConfig;
}

function buildTransportConfig(transportDetails) {
  if (!transportDetails) return null;
  const type = String(transportDetails.type || 'tcp').toLowerCase();
  if (type === 'tcp') return null;

  if (type === 'ws') {
    const transport = {
      type: 'ws',
      path: transportDetails.path || '/'
    };
    if (transportDetails.headers && Object.keys(transportDetails.headers).length) transport.headers = transportDetails.headers;
    if (transportDetails.maxEarlyData) transport.max_early_data = Number(transportDetails.maxEarlyData);
    if (transportDetails.earlyDataHeaderName) transport.early_data_header_name = transportDetails.earlyDataHeaderName;
    return transport;
  }

  if (type === 'grpc') {
    return {
      type: 'grpc',
      service_name: transportDetails.serviceName || 'grpc'
    };
  }

  if (type === 'http') {
    const transport = {
      type: 'http',
      path: transportDetails.path || '/'
    };
    if (transportDetails.host) transport.host = [transportDetails.host];
    if (transportDetails.headers && Object.keys(transportDetails.headers).length) transport.headers = transportDetails.headers;
    return transport;
  }

  if (type === 'httpupgrade') {
    const transport = {
      type: 'httpupgrade',
      path: transportDetails.path || '/'
    };
    if (transportDetails.host) transport.host = transportDetails.host;
    if (transportDetails.headers && Object.keys(transportDetails.headers).length) transport.headers = transportDetails.headers;
    return transport;
  }

  return null;
}

function buildSingboxOutbound(node) {
  const transport = buildTransportConfig(node.details.transport || { type: node.network });
  const tlsConfig = buildTlsOptions(node.details.tls, node.server);
  const base = {
    type: node.protocol,
    tag: 'proxy',
    server: node.server,
    server_port: node.port
  };

  if (node.protocol === 'vmess') {
    if (!node.details.uuid) throw new Error('VMess 节点缺少 UUID');
    base.uuid = node.details.uuid;
    base.security = node.details.cipher || 'auto';
    base.alter_id = Number(node.details.alterId || 0);
  } else if (node.protocol === 'vless') {
    const uuid = node.details.username || node.details.uuid;
    if (!uuid) throw new Error('VLESS 节点缺少 UUID');
    base.uuid = uuid;
    if (node.details.flow) base.flow = node.details.flow;
    if (node.details.packetEncoding) base.packet_encoding = node.details.packetEncoding;
  } else if (node.protocol === 'trojan') {
    const password = node.details.username || node.details.password;
    if (!password) throw new Error('Trojan 节点缺少密码');
    base.password = password;
  } else if (node.protocol === 'ss') {
    if (!node.details.method || !node.details.password) throw new Error('Shadowsocks 节点缺少 method/password');
    base.method = node.details.method;
    base.password = node.details.password;
    if (node.details.plugin) base.plugin = node.details.plugin;
    if (node.details.pluginOpts) base.plugin_opts = node.details.pluginOpts;
  } else {
    throw new Error(`协议 ${node.protocol} 还未接入 sing-box 真测速`);
  }

  if (tlsConfig) base.tls = tlsConfig;
  if (transport) base.transport = transport;
  return base;
}

function createSingboxConfig(node, localPort) {
  const outbound = buildSingboxOutbound(node);
  return {
    log: { disabled: true },
    inbounds: [
      {
        type: 'mixed',
        tag: 'mixed-in',
        listen: '127.0.0.1',
        listen_port: localPort
      }
    ],
    outbounds: [
      outbound,
      { type: 'direct', tag: 'direct' },
      { type: 'block', tag: 'block' }
    ],
    route: {
      final: 'proxy'
    }
  };
}

function parseHttpStatusLine(buffer) {
  const text = buffer.toString('utf8');
  const firstLine = text.split('\r\n')[0] || '';
  const match = firstLine.match(/^HTTP\/\d\.\d\s+(\d{3})/i);
  return match ? Number(match[1]) : null;
}

function isValidProbeStatus(target, statusCode) {
  if (!statusCode) return false;
  return target.validStatusCodes.includes(statusCode) || (statusCode >= 200 && statusCode < 400);
}

function measureHttpThroughProxy(proxyPort, target, timeoutMs) {
  const targetUrl = new URL(target.url);
  if (targetUrl.protocol === 'https:') return measureHttpsThroughProxy(proxyPort, target, timeoutMs);

  return new Promise((resolve) => {
    const startedAt = Date.now();
    const socket = net.connect({ host: '127.0.0.1', port: proxyPort });
    let buffer = Buffer.alloc(0);
    let settled = false;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(result);
    };

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => {
      socket.write([
        `GET ${target.url} HTTP/1.1`,
        `Host: ${targetUrl.host}`,
        'Connection: close',
        'User-Agent: airport-status/1.0',
        '',
        ''
      ].join('\r\n'));
    });
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (!buffer.includes(Buffer.from('\r\n\r\n'))) return;
      const statusCode = parseHttpStatusLine(buffer);
      if (isValidProbeStatus(target, statusCode)) {
        finish({ ok: true, latency: Date.now() - startedAt, message: `真链接成功 · ${target.label} HTTP ${statusCode}` });
      } else {
        finish({ ok: false, latency: null, message: `真链接失败 · ${target.label} HTTP ${statusCode || '未知'}` });
      }
    });
    socket.once('timeout', () => finish({ ok: false, latency: null, message: `真链接超时 · ${target.label}` }));
    socket.once('error', (error) => finish({ ok: false, latency: null, message: `真链接失败 · ${error.code || error.message}` }));
  });
}

function measureHttpsThroughProxy(proxyPort, target, timeoutMs) {
  const targetUrl = new URL(target.url);
  return new Promise((resolve) => {
    const startedAt = Date.now();
    const rawSocket = net.connect({ host: '127.0.0.1', port: proxyPort });
    let buffer = Buffer.alloc(0);
    let tlsSocket = null;
    let settled = false;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      rawSocket.destroy();
      if (tlsSocket) tlsSocket.destroy();
      resolve(result);
    };

    rawSocket.setTimeout(timeoutMs);
    rawSocket.once('connect', () => {
      rawSocket.write([
        `CONNECT ${targetUrl.hostname}:${targetUrl.port || 443} HTTP/1.1`,
        `Host: ${targetUrl.hostname}:${targetUrl.port || 443}`,
        'Proxy-Connection: keep-alive',
        '',
        ''
      ].join('\r\n'));
    });

    rawSocket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (!buffer.includes(Buffer.from('\r\n\r\n'))) return;
      rawSocket.removeAllListeners('data');
      rawSocket.removeAllListeners('timeout');
      const statusCode = parseHttpStatusLine(buffer);
      if (statusCode !== 200) {
        finish({ ok: false, latency: null, message: `代理 CONNECT 失败 · HTTP ${statusCode || '未知'}` });
        return;
      }

      tlsSocket = tls.connect({
        socket: rawSocket,
        servername: targetUrl.hostname,
        rejectUnauthorized: false
      }, () => {
        tlsSocket.write([
          `GET ${targetUrl.pathname || '/'}${targetUrl.search || ''} HTTP/1.1`,
          `Host: ${targetUrl.host}`,
          'Connection: close',
          'User-Agent: airport-status/1.0',
          '',
          ''
        ].join('\r\n'));
      });

      let responseBuffer = Buffer.alloc(0);
      tlsSocket.setTimeout(timeoutMs);
      tlsSocket.on('data', (data) => {
        responseBuffer = Buffer.concat([responseBuffer, data]);
        if (!responseBuffer.includes(Buffer.from('\r\n\r\n'))) return;
        const responseCode = parseHttpStatusLine(responseBuffer);
        if (isValidProbeStatus(target, responseCode)) {
          finish({ ok: true, latency: Date.now() - startedAt, message: `真链接成功 · ${target.label} HTTP ${responseCode}` });
        } else {
          finish({ ok: false, latency: null, message: `真链接失败 · ${target.label} HTTP ${responseCode || '未知'}` });
        }
      });
      tlsSocket.once('timeout', () => finish({ ok: false, latency: null, message: `真链接超时 · ${target.label}` }));
      tlsSocket.once('error', (error) => finish({ ok: false, latency: null, message: `TLS 代理失败 · ${error.code || error.message}` }));
    });

    rawSocket.once('timeout', () => finish({ ok: false, latency: null, message: `代理建立超时 · ${target.label}` }));
    rawSocket.once('error', (error) => finish({ ok: false, latency: null, message: `代理建立失败 · ${error.code || error.message}` }));
  });
}

async function runRealLinkProbe(node, timeoutMs) {
  if (!node.realLinkSupported) {
    return {
      ok: false,
      latency: null,
      message: '当前节点协议或传输方式暂不支持 sing-box 真测速'
    };
  }

  const target = getProbeTargetConfig(APP_STATE.config && APP_STATE.config.probeTarget);
  const localPort = await getFreePort();
  const tempConfigPath = path.join(
    os.tmpdir(),
    `airport-status-singbox-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}.json`
  );
  fs.writeFileSync(tempConfigPath, JSON.stringify(createSingboxConfig(node, localPort), null, 2), 'utf8');

  let child;
  let stderr = '';

  try {
    child = spawn(APP_STATE.config.singboxBinary, ['run', '-c', tempConfigPath], {
      stdio: ['ignore', 'ignore', 'pipe'],
      windowsHide: true
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
      if (stderr.length > 4000) stderr = stderr.slice(-4000);
    });

    await waitForTcpPort(localPort, Math.min(timeoutMs, 8000), child);
    const result = await measureHttpThroughProxy(localPort, target, timeoutMs);
    if (!result.ok && stderr.trim()) {
      return {
        ...result,
        message: `${result.message} · sing-box: ${stderr.trim().split(/\r?\n/).slice(-1)[0]}`
      };
    }
    return result;
  } catch (error) {
    const stderrMessage = stderr.trim().split(/\r?\n/).slice(-1)[0];
    return {
      ok: false,
      latency: null,
      message: `真链接测速失败 · ${stderrMessage || error.message}`
    };
  } finally {
    if (child && child.exitCode === null) {
      child.kill();
      await new Promise((resolve) => setTimeout(resolve, 120));
      if (child.exitCode === null) child.kill('SIGKILL');
    }
    fs.unlink(tempConfigPath, () => {});
  }
}
async function probeNode(node, timeoutMs) {
  if (APP_STATE.config && APP_STATE.config.realLinkTestEnabled) {
    if (node.probeType === 'udp') {
      return {
        ok: false,
        latency: null,
        status: 'offline',
        message: '当前节点为 UDP/QUIC 协议，暂不支持 sing-box 真测速或握手回退检测'
      };
    }

    if (!APP_STATE.singboxAvailable) {
      const fallback = await (node.probeType === 'tls' ? tlsProbe(node, timeoutMs) : tcpProbe(node, timeoutMs));
      return {
        ...fallback,
        message: `${fallback.message} · 真链接延迟开关已开，但未检测到 sing-box，已回退握手检测`
      };
    }

    const realResult = await runRealLinkProbe(node, timeoutMs);
    if (realResult.ok) return realResult;

    const fallback = await (node.probeType === 'tls' ? tlsProbe(node, timeoutMs) : tcpProbe(node, timeoutMs));
    const diagnostic = fallback.ok ? `握手诊断: ${fallback.message}` : `握手诊断失败: ${fallback.message}`;
    return {
      ok: false,
      latency: null,
      status: fallback.ok ? 'proxy_failed' : 'offline',
      message: `${realResult.message} · ${diagnostic}`
    };
  }

  if (node.probeType === 'udp') {
    return {
      ok: false,
      latency: null,
      message: '当前版本未实现 UDP/QUIC 真连检测'
    };
  }

  if (node.probeType === 'tls') return tlsProbe(node, timeoutMs);
  return tcpProbe(node, timeoutMs);
}

function classifyStatus(result) {
  if (result && result.status) return result.status;
  if (!result.ok) return 'offline';
  if (result.latency <= 250) return 'online';
  if (result.latency <= 800) return 'degraded';
  return 'slow';
}

async function runChecks(reason = 'interval', selectedIds = null) {
  if (APP_STATE.running) return;
  APP_STATE.running = true;
  APP_STATE.lastError = null;

  try {
    APP_STATE.config = readConfig();
    APP_STATE.singboxAvailable = detectSingbox(APP_STATE.config.singboxBinary);
    await loadConfiguredNodes();
    const timeoutMs = APP_STATE.config.timeoutMs;
    const concurrency = APP_STATE.config.concurrency;
    const checkedAt = new Date().toISOString();
    const selectedSet = Array.isArray(selectedIds) && selectedIds.length ? new Set(selectedIds) : null;
    const queue = selectedSet
      ? APP_STATE.nodes.filter((node) => selectedSet.has(node.id))
      : [...APP_STATE.nodes];

    async function worker() {
      while (queue.length) {
        const node = queue.shift();
        if (!node) return;
        const result = await probeNode(node, timeoutMs);
        node.latency = result.latency;
        node.message = result.message;
        node.status = classifyStatus(result);
        node.checkedAt = checkedAt;
        node.reason = reason;
        addHistoryEntry(node);
      }
    }

    await Promise.all(Array.from({ length: Math.min(concurrency, queue.length || 1) }, worker));
    saveHistory();

    APP_STATE.lastRunAt = checkedAt;
    APP_STATE.nextRunAt = new Date(Date.now() + APP_STATE.config.refreshIntervalSeconds * 1000).toISOString();
  } catch (error) {
    APP_STATE.lastError = error.message;
    APP_STATE.lastRunAt = new Date().toISOString();
    APP_STATE.nextRunAt = new Date(Date.now() + (APP_STATE.config ? APP_STATE.config.refreshIntervalSeconds : 60) * 1000).toISOString();
  } finally {
    APP_STATE.running = false;
  }
}

function scheduleNextRun() {
  if (APP_STATE.timer) {
    clearTimeout(APP_STATE.timer);
    APP_STATE.timer = null;
  }

  const intervalMs = (APP_STATE.config ? APP_STATE.config.refreshIntervalSeconds : 60) * 1000;
  APP_STATE.nextRunAt = new Date(Date.now() + intervalMs).toISOString();
  APP_STATE.timer = setTimeout(async () => {
    try {
      await runChecks('interval');
    } catch (error) {
      APP_STATE.lastError = error.message;
    } finally {
      scheduleNextRun();
    }
  }, intervalMs);
}

function getSummary() {
  const summary = { total: APP_STATE.nodes.length, online: 0, offline: 0, degraded: 0, slow: 0, proxyFailed: 0, avgLatency: null };
  const latencies = [];

  for (const node of APP_STATE.nodes) {
    if (node.status === 'online') summary.online += 1;
    if (node.status === 'offline') summary.offline += 1;
    if (node.status === 'degraded') summary.degraded += 1;
    if (node.status === 'slow') summary.slow += 1;
    if (node.status === 'proxy_failed') summary.proxyFailed += 1;
    if (typeof node.latency === 'number') latencies.push(node.latency);
  }

  if (latencies.length) {
    summary.avgLatency = Math.round(latencies.reduce((sum, value) => sum + value, 0) / latencies.length);
  }

  return summary;
}

function sendJson(res, statusCode, payload) {
  const text = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(text);
}

function sendFile(res, filePath) {
  if (!fs.existsSync(filePath)) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not Found');
    return;
  }

  const ext = path.extname(filePath).toLowerCase();
  const contentType = ext === '.html' ? 'text/html; charset=utf-8'
    : ext === '.css' ? 'text/css; charset=utf-8'
    : ext === '.js' ? 'application/javascript; charset=utf-8'
    : 'text/plain; charset=utf-8';

  res.writeHead(200, { 'Content-Type': contentType, 'Cache-Control': 'no-store' });
  fs.createReadStream(filePath).pipe(res);
}

const server = http.createServer(async (req, res) => {
  const incomingUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);

  if (req.method === 'GET' && incomingUrl.pathname === '/api/config') {
    sendJson(res, 200, { config: serializeConfig(APP_STATE.config || readConfig()) });
    return;
  }

  if (req.method === 'GET' && incomingUrl.pathname === '/api/status') {
    sendJson(res, 200, {
      summary: getSummary(),
      lastRunAt: APP_STATE.lastRunAt,
      nextRunAt: APP_STATE.nextRunAt,
      running: APP_STATE.running,
      error: APP_STATE.lastError,
      config: {
        refreshIntervalSeconds: APP_STATE.config ? APP_STATE.config.refreshIntervalSeconds : 60,
        timeoutMs: APP_STATE.config ? APP_STATE.config.timeoutMs : 5000,
        concurrency: APP_STATE.config ? APP_STATE.config.concurrency : 10,
        probeTarget: APP_STATE.config ? APP_STATE.config.probeTarget : 'gstatic',
        realLinkTestEnabled: APP_STATE.config ? APP_STATE.config.realLinkTestEnabled : false,
        subscriptionCount: APP_STATE.config && Array.isArray(APP_STATE.config.subscriptionUrls) ? APP_STATE.config.subscriptionUrls.length : 0
      },
      nodes: APP_STATE.nodes
        .map((node) => ({
          ...node,
          history: buildNodeHistory(node)
        }))
        .sort((a, b) => {
          const aAvailable = isAvailableStatus(a.status) ? 1 : 0;
          const bAvailable = isAvailableStatus(b.status) ? 1 : 0;
          if (aAvailable !== bAvailable) return bAvailable - aAvailable;
          if (typeof a.latency === 'number' && typeof b.latency === 'number') return a.latency - b.latency;
          if (typeof a.latency === 'number') return -1;
          if (typeof b.latency === 'number') return 1;
          return a.name.localeCompare(b.name, 'zh-CN');
        })
    });
    return;
  }
  if (req.method === 'GET' && incomingUrl.pathname === '/api/health') {
    sendJson(res, 200, {
      ok: true,
      uptimeSeconds: Math.round(process.uptime()),
      mode: APP_STATE.config && APP_STATE.config.realLinkTestEnabled ? 'real-link' : 'handshake',
      singboxAvailable: APP_STATE.singboxAvailable,
      singboxBinary: APP_STATE.config ? APP_STATE.config.singboxBinary : 'sing-box',
      probeTarget: APP_STATE.config ? APP_STATE.config.probeTarget : 'gstatic',
      subscriptionCount: APP_STATE.config && Array.isArray(APP_STATE.config.subscriptionUrls) ? APP_STATE.config.subscriptionUrls.length : 0,
      nodeCount: APP_STATE.nodes.length,
      supportedRealLinkCount: APP_STATE.nodes.filter((node) => node.realLinkSupported).length,
      lastRunAt: APP_STATE.lastRunAt,
      lastError: APP_STATE.lastError
    });
    return;
  }

  if (req.method === 'POST' && incomingUrl.pathname === '/api/config') {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', async () => {
      try {
        const payload = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        const nextConfig = saveConfig(payload);
        APP_STATE.config = nextConfig;
        await runChecks('config-save');
        scheduleNextRun();
        sendJson(res, 200, { ok: true, config: serializeConfig(APP_STATE.config) });
      } catch (error) {
        sendJson(res, 400, { ok: false, error: error.message });
      }
    });
    return;
  }

  if (req.method === 'POST' && incomingUrl.pathname === '/api/test-now') {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', async () => {
      try {
        const payload = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
        const selectedIds = Array.isArray(payload.selectedIds) ? payload.selectedIds.map((item) => String(item)) : null;
        await runChecks('manual', selectedIds);
        scheduleNextRun();
        sendJson(res, 200, { ok: true });
      } catch (error) {
        sendJson(res, 400, { ok: false, error: error.message });
      }
    });
    return;
  }

  if (req.method === 'GET' && (incomingUrl.pathname === '/' || incomingUrl.pathname === '/index.html')) {
    sendFile(res, path.join(PUBLIC_DIR, 'index.html'));
    return;
  }

  sendFile(res, path.join(PUBLIC_DIR, incomingUrl.pathname.replace(/^\/+/, '')));
});

async function start() {
  APP_STATE.config = readConfig();
  loadHistory();
  await runChecks('startup');
  scheduleNextRun();

  server.listen(APP_STATE.config.listenPort, APP_STATE.config.listenHost, () => {
    console.log(`Airport status listening on http://${APP_STATE.config.listenHost}:${APP_STATE.config.listenPort}`);
  });
}

start().catch((error) => {
  console.error(error);
  process.exit(1);
});
