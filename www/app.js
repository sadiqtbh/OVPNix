// ovpnix — interface controller
// Developer: Yeasin Arafat Sadiq (www.sadiqtbh.dev)
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));
  const hasHost = !!(window.chrome && window.chrome.webview);

  // ------------------------------------------------------------------ State
  const DEFAULTS = { killSwitch: true, dnsProtection: true, dnsProvider: 'cloudflare', driver: 'auto', autoStart: false, autoConnect: false, closeToTray: true, ipv6Shield: true, theme: 'light', autoReconnect: true, wifiTrust: false, trustedNets: [], tunnelMode: 'full', splitRules: [], proxySystem: true, proxyBypass: true, proxyPretest: true, proxyAuto: false, lastProxy: '' };

  const state = {
    status: 'disconnected',           // disconnected | connecting | connected | blocked
    profiles: [],
    activeId: null,
    settings: Object.assign({}, DEFAULTS),
    startTime: null,
    connectStartedAt: 0,
    userStop: false,
    stats: { bytesIn: 0, bytesOut: 0, speedIn: 0, speedOut: 0, lastAt: 0, peakIn: 0 },
    history: Array.from({ length: 60 }, () => ({ down: 0, up: 0 })),
    ip: '—',
    protoLabel: '—',
    directIp: null,
    publicIp: null,
    logs: [],
    logLevel: 'all',
    logFilter: '',
    autoConnectDone: false,
    pings: {}, pinging: false, wantFastest: false,
    retry: 0, reconnectTimer: null,
    ssid: null, ssidKnown: false, armSilent: false,
    proxies: [], proxyRt: { state: 'disconnected', id: null, port: 0, systemProxy: false, label: '' },
    gateway: { on: false, port: 0 }, apps: [], pxTests: {}, editingProxy: null, pxType: 'http', ptab: 'proxy'
  };

  let connectPoll = null, connectSlowTimer = null, uptimeTimer = null, pendingCred = null, pingTimer = null, wifiTimer = null;

  // ------------------------------------------------------------ Persistence
  function loadSettings() {
    try {
      const saved = JSON.parse(localStorage.getItem('ovpnix_settings') || '{}');
      Object.assign(state.settings, saved);
      if (saved.uiv !== 3) { state.settings.theme = 'light'; }
      state.settings.uiv = 3;
      if (!['system', 'light', 'dark'].includes(state.settings.theme)) state.settings.theme = 'light';
      if (state.settings.driver === 'dco') state.settings.driver = 'ovpn-dco';
      if (!Array.isArray(state.settings.trustedNets)) state.settings.trustedNets = [];
      if (!Array.isArray(state.settings.splitRules)) state.settings.splitRules = [];
      if (!['full', 'apps', 'only', 'bypass'].includes(state.settings.tunnelMode)) state.settings.tunnelMode = 'full';
    } catch (e) { /* keep defaults */ }
  }
  function saveSettings() {
    try { localStorage.setItem('ovpnix_settings', JSON.stringify(state.settings)); } catch (e) {}
    send('saveSettings', { settings: state.settings });
  }
  function loadProfiles() {
    let list = [];
    try { list = JSON.parse(localStorage.getItem('ovpnix_profiles') || '[]'); } catch (e) {}
    if (!Array.isArray(list)) list = [];
    let migrated = false;
    state.profiles = list.filter(p => p && p.id && p.name && !/^profile-(us|uk|de|sg)-/.test(p.id)).map(p => {
      // Older versions kept passwords in plain text here. Move them into the Windows-encrypted vault.
      if (p.username && p.password) {
        send('saveCredential', { profileId: p.id, username: p.username, password: p.password });
        p.hasCreds = true;
        migrated = true;
      }
      delete p.username; delete p.password; delete p.flag;
      p.server = p.server || 'unknown';
      p.port = String(p.port || '');
      p.proto = p.proto || 'udp';
      if (!p.country) p.country = detectCountry(p.name, p.server);
      return p;
    });
    if (migrated) saveProfiles();
    let last = null;
    try { last = localStorage.getItem('ovpnix_last_profile'); } catch (e) {}
    state.activeId = (state.profiles.find(p => p.id === last) || state.profiles[0] || {}).id || null;
  }
  function saveProfiles() {
    try { localStorage.setItem('ovpnix_profiles', JSON.stringify(state.profiles)); }
    catch (e) { toast('Could not save profiles: storage is full.'); }
  }

  // ----------------------------------------------------------- Native bridge
  function send(action, payload) {
    if (!hasHost) return;
    try { window.chrome.webview.postMessage({ action, payload: payload || {} }); } catch (e) { console.error(e); }
  }

  function setupBridge() {
    if (!hasHost) return;
    window.chrome.webview.addEventListener('message', (event) => {
      let msg = event.data;
      if (typeof msg === 'string') { try { msg = JSON.parse(msg); } catch (e) { return; } }
      if (!msg || !msg.action) return;
      switch (msg.action) {
        case 'statusChanged': return onStatus(msg.status, msg.info || {});
        case 'statusQueryResponse': return onStatusQuery(msg);
        case 'log': return addLog(String(msg.text || ''), msg.level);
        case 'traffic': return onTraffic(msg);
        case 'windowStateChanged': return onWindowState(msg.state);
        case 'importFile': return importText(msg.name, msg.content);
        case 'toast': return toast(msg.text);
        case 'pingResult': return onPing(msg.results || []);
        case 'wifiState': return onWifi(msg.ssid || null);
        case 'proxyTestResult': return onProxyTest(msg.tag, msg.result || {});
        case 'proxyStatus': return onProxyStatus(msg);
        case 'gatewayStatus': return onGatewayStatus(msg);
        case 'gatewayCheckResult': return onGatewayCheck(msg.result || {});
        case 'appPicked': return onAppPicked(msg);
        case 'hostInfo': if (msg.version) $('aboutVersion').textContent = String(msg.version).split('+')[0]; return;
      }
    });
    send('ready');
    send('saveSettings', { settings: state.settings });
    send('queryStatus');
    pollWifi();
    setTimeout(maybeAutoProxy, 1500);
    wifiTimer = setInterval(() => { if (state.settings.wifiTrust) pollWifi(); }, 10000);
  }

  function onStatus(status, info) {
    if (status === 'CONNECTING') {
      if (state.status !== 'connecting') { state.status = 'connecting'; render(); }
    } else if (status === 'CONNECTED') {
      onConnected(info);
    } else if (status === 'DISCONNECTED') {
      // A late "disconnected" from the tunnel we just replaced must not cancel the new attempt.
      if (state.status === 'connecting' && !info.reason && Date.now() - state.connectStartedAt < 2500) return;
      onDisconnected(info.reason || null);
    }
  }

  function onStatusQuery(msg) {
    if (msg.status === 'CONNECTED' && state.status !== 'connected') {
      onConnected({ assignedIp: msg.assignedIp });
    } else if (msg.status === 'DISCONNECTED' && !msg.isRunning && state.status === 'connecting' && Date.now() - state.connectStartedAt > 2500) {
      onDisconnected('failed');
    } else if (msg.status === 'DISCONNECTED' && !state.autoConnectDone) {
      maybeAutoConnect();
    }
    state.autoConnectDone = true;
  }

  function onTraffic(m) {
    const s = state.stats;
    s.bytesIn = m.bytesIn || 0; s.bytesOut = m.bytesOut || 0;
    s.speedIn = m.speedIn || 0; s.speedOut = m.speedOut || 0;
    s.lastAt = Date.now();
    if (s.speedIn > s.peakIn) s.peakIn = s.speedIn;
  }

  function onWindowState(st) {
    const max = st === 'Maximized';
    $('app').classList.toggle('maximized', max);
    $('btnMax').setAttribute('aria-label', max ? 'Restore' : 'Maximize');
    $('btnMax').innerHTML = max
      ? '<svg width="10" height="10" viewBox="0 0 10 10"><path d="M2.5 2.5V.5h7v7h-2" fill="none" stroke="currentColor"/><rect x=".5" y="2.5" width="7" height="7" fill="none" stroke="currentColor"/></svg>'
      : '<svg width="10" height="10" viewBox="0 0 10 10"><rect x=".5" y=".5" width="9" height="9" fill="none" stroke="currentColor"/></svg>';
  }

  // -------------------------------------------------------------------- Time
  const pad = (n) => String(n).padStart(2, '0');
  const clock = () => { const d = new Date(); return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds()); };
  function fmtDuration(ms) {
    const t = Math.max(0, Math.floor(ms / 1000));
    return pad(Math.floor(t / 3600)) + ':' + pad(Math.floor((t % 3600) / 60)) + ':' + pad(t % 60);
  }
  function fmtBytes(b) {
    if (!b) return '0 B';
    const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
    return (i === 0 ? b.toFixed(0) : b.toFixed(b >= 100 ? 0 : 1)) + ' ' + u[i];
  }
  function fmtSpeed(kbs) {
    if (kbs >= 1024) return (kbs / 1024).toFixed(1) + ' MB/s';
    return Math.round(kbs) + ' KB/s';
  }

  // ------------------------------------------------------------------- Toast
  let toastTimer = null;
  function toast(text) {
    const t = $('toast');
    t.textContent = text; t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.hidden = true; }, 3200);
  }

  // ------------------------------------------------------------------ Dialog
  let dlgResolve = null, dlgReturnFocus = null, dlgMode = 'confirm';
  function openDialog(opts) {
    return new Promise((resolve) => {
      dlgResolve = resolve; dlgMode = opts.form ? 'form' : opts.select ? 'select' : 'confirm';
      dlgReturnFocus = document.activeElement;
      $('dlgTitle').textContent = opts.title;
      $('dlgBody').textContent = opts.body || '';
      $('dlgBody').hidden = !opts.body;
      $('dlgForm').hidden = !opts.form;
      $('dlgSelectWrap').hidden = !opts.select;
      if (opts.select) { const s = $('dlgSelect'); s.textContent = ''; opts.select.forEach(([v, t]) => { const o = document.createElement('option'); o.value = v; o.textContent = t; s.appendChild(o); }); s.value = opts.selected || ''; }
      $('dlgError').hidden = true;
      $('dlgOk').textContent = opts.ok || 'OK';
      $('dlgOk').className = 'btn ' + (opts.danger ? 'btn-danger' : 'btn-primary');
      $('dlgCancel').textContent = opts.cancel || 'Cancel';
      if (opts.form) {
        $('dlgUser').value = opts.username || '';
        $('dlgPass').value = '';
        $('dlgRemember').checked = true;
      }
      $('scrim').hidden = false;
      (opts.form ? $('dlgUser') : opts.select ? $('dlgSelect') : $('dlgOk')).focus();
    });
  }
  function closeDialog(result) {
    $('scrim').hidden = true;
    const r = dlgResolve; dlgResolve = null;
    $('dlgPass').value = '';
    if (dlgReturnFocus && dlgReturnFocus.focus) { try { dlgReturnFocus.focus(); } catch (e) {} }
    if (r) r(result);
  }
  function setupDialog() {
    $('dlgCancel').addEventListener('click', () => closeDialog(null));
    $('scrim').addEventListener('mousedown', (e) => { if (e.target === $('scrim')) closeDialog(null); });
    $('dlgForm').addEventListener('submit', (e) => { e.preventDefault(); submitDialog(); });
    $('dlgOk').addEventListener('click', submitDialog);
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        if (!$('scrim').hidden) closeDialog(null);
        else closeMenu();
      }
      if (e.key === 'Tab' && !$('scrim').hidden) {
        const f = $$('input:not([hidden]), select, button', $('dialog')).filter(x => x.offsetParent !== null);
        if (!f.length) return;
        const first = f[0], last = f[f.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      }
      if (e.key === 'Enter' && !$('scrim').hidden && dlgMode === 'confirm' && document.activeElement === $('dlgOk')) { /* default click */ }
    });
  }
  function submitDialog() {
    if (dlgMode === 'form') {
      const u = $('dlgUser').value.trim(), p = $('dlgPass').value;
      if (!u || !p) {
        $('dlgError').textContent = 'Enter both a username and a password.';
        $('dlgError').hidden = false;
        (u ? $('dlgPass') : $('dlgUser')).focus();
        return;
      }
      closeDialog({ username: u, password: p, remember: $('dlgRemember').checked });
    } else if (dlgMode === 'select') {
      closeDialog($('dlgSelect').value);
    } else {
      closeDialog(true);
    }
  }
  const confirmDialog = (o) => openDialog(o);
  const askCredentials = (profile, note) => openDialog({
    title: 'Sign in to ' + profile.name,
    body: note || 'This profile needs a username and password.',
    form: true, ok: 'Connect', username: ''
  });

  // ------------------------------------------------------------- Navigation
  function showPage(id) {
    $$('.page').forEach(p => { p.hidden = p.dataset.page !== id; });
    $$('[data-nav]').forEach(b => { if (b.dataset.nav === id) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); });
    $('main').scrollTop = 0;
    $('main').classList.toggle('is-home', id === 'home');
    closeMenu();
    if (id === 'activity') drawCharts();
    if (id === 'protection') renderProtection();
    if (id === 'logs') renderLogs(true);
    if (id === 'activity') renderHistory();
    if (id === 'proxy') { renderProxyPage(); }
    if (id === 'settings') { renderWifi(); pollWifi(); }
  }

  // --------------------------------------------------------------- Countries
  const ALL = "ad ae af ag ai al am ao ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh er es et fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gt gu gw gy hk hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pc pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug um un us uy uz va vc ve vg vi vn vu wf ws xk xx ye yt za zm zw".split(' ');
  const CODES = new Set(ALL);
  const ALIASES = { usa: 'US', america: 'US', uk: 'GB', britain: 'GB', england: 'GB', scotland: 'GB', uae: 'AE', emirates: 'AE', korea: 'KR', russia: 'RU', vietnam: 'VN', czechia: 'CZ', holland: 'NL', turkiye: 'TR', hongkong: 'HK', newyork: 'US', chicago: 'US', losangeles: 'US', dallas: 'US', miami: 'US', seattle: 'US', atlanta: 'US', ashburn: 'US', london: 'GB', manchester: 'GB', frankfurt: 'DE', berlin: 'DE', nuremberg: 'DE', amsterdam: 'NL', toronto: 'CA', montreal: 'CA', vancouver: 'CA', paris: 'FR', tokyo: 'JP', osaka: 'JP', sydney: 'AU', melbourne: 'AU', mumbai: 'IN', delhi: 'IN', dhaka: 'BD', zurich: 'CH', stockholm: 'SE', helsinki: 'FI', warsaw: 'PL', istanbul: 'TR', madrid: 'ES', milan: 'IT', seoul: 'KR', dubai: 'AE', dublin: 'IE', singapore: 'SG', moscow: 'RU', saopaulo: 'BR', johannesburg: 'ZA', kuwaitcity: 'KW' };
  const AMBIGUOUS = new Set(['in', 'at', 'no', 'it', 'be', 'my', 'id', 'is', 'as', 'so', 'do', 'me', 'or', 'to', 'by', 'am', 'ad', 'al', 'ar', 'cc']);
  let NAME_TO_CODE = null;
  const regionName = (c) => { try { return new Intl.DisplayNames(['en'], { type: 'region' }).of(c.toUpperCase()); } catch (e) { return c; } };
  function nameIndex() {
    if (NAME_TO_CODE) return NAME_TO_CODE;
    NAME_TO_CODE = {};
    ALL.forEach(c => { const n = regionName(c).toLowerCase().replace(/[^a-z]/g, ''); if (n.length > 3) NAME_TO_CODE[n] = c.toUpperCase(); });
    return NAME_TO_CODE;
  }
  function detectCountry(name, server) {
    const nameTokens = String(name || '').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    const host = String(server || '').toLowerCase();
    const hostLabels = host.split('.').filter(Boolean);
    const joined = nameTokens.join('');
    const hostJoined = host.replace(/[^a-z]/g, '');
    const idx = nameIndex();
    for (const k in idx) if (joined.includes(k) || hostJoined.includes(k)) return idx[k];
    for (const k in ALIASES) if (joined.includes(k) || hostJoined.includes(k)) return ALIASES[k];
    const fix = (c) => (c === 'uk' ? 'GB' : c.toUpperCase());
    const tokens = nameTokens.concat(hostLabels[0] ? hostLabels[0].split(/[^a-z0-9]+/).filter(Boolean) : []);
    for (const t of tokens) {
      const m = /^([a-z]{2})(\d{1,4})$/.exec(t);                       // us12, de1234
      if (m && (CODES.has(m[1]) || m[1] === 'uk')) return fix(m[1]);
    }
    if (nameTokens[0] && (CODES.has(nameTokens[0]) || nameTokens[0] === 'uk') && !AMBIGUOUS.has(nameTokens[0])) return fix(nameTokens[0]);
    const tld = hostLabels.length > 1 ? hostLabels[hostLabels.length - 1] : '';
    if (tld.length === 2 && CODES.has(tld) && !['io', 'co', 'tv', 'me', 'ai', 'cc', 'ws', 'to'].includes(tld)) return fix(tld);
    return '';
  }
  function hueOf(str) { let h = 0; for (let i = 0; i < str.length; i++) h = (h * 31 + str.charCodeAt(i)) % 360; return h; }
  function monogram(p) {
    const el = document.createElement('span');
    const code = (p.country || '').toLowerCase();
    el.className = 'mono';
    el.setAttribute('aria-hidden', 'true');
    if (code && CODES.has(code)) {
      el.classList.add('flag');
      const img = document.createElement('img');
      img.src = 'flags/' + code + '.svg'; img.alt = ''; img.width = 34; img.height = 34; img.draggable = false;
      img.addEventListener('error', () => { el.classList.remove('flag'); el.textContent = p.country; img.remove(); });
      el.title = regionName(code);
      el.appendChild(img);
      return el;
    }
    el.dataset.hue = '1';
    el.style.setProperty('--hue', hueOf(p.name));
    el.textContent = String(p.name).replace(/[^a-z0-9]/gi, '').slice(0, 2).toUpperCase() || '?';
    return el;
  }
  async function pickCountry(p) {
    const list = ALL.map(c => [c.toUpperCase(), regionName(c)]).sort((a, b) => a[1].localeCompare(b[1]));
    const v = await openDialog({ title: 'Country for “' + p.name + '”', body: 'Sets the flag and the map pin. ovpnix guesses this from the name and server address.', select: [['', 'Not set']].concat(list), selected: p.country || '', ok: 'Save' });
    if (v === null) return;
    p.country = v; saveProfiles(); render();
  }

  // ------------------------------------------------------------ Config parse
  function applyNordFixes(cfg) {
    cfg = cfg.replace(/^remote[ \t]+(\S+)(?:[ \t]+(?:53|1194))?(?:[ \t]+\w+)?[^\n]*$/m, 'remote $1 1233\nremote $1 1231\nremote $1 1232\nremote $1 1234\nremote-random');
    if (cfg.includes('<tls-crypt>')) cfg = cfg.replace('<tls-crypt>', 'key-direction 1\n<tls-auth>').replace('</tls-crypt>', '</tls-auth>');
    if (!cfg.includes('pull-filter ignore "comp-lzo"')) cfg = 'pull-filter ignore "comp-lzo"\n' + cfg;
    if (!cfg.includes('auth SHA512')) cfg = 'auth SHA512\n' + cfg;
    if (!cfg.includes('cipher AES-256-CBC')) cfg = 'cipher AES-256-CBC\n' + cfg;
    return cfg.replace(/^explicit-exit-notify.*$/gm, '');
  }

  function parseConfig(fileName, content) {
    let text = String(content).replace(/^﻿/, '').replace(/\r\n?/g, '\n');
    const base = fileName.replace(/\.(ovpn|conf|wg|txt)$/i, '');
    const id = 'profile-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 7);

    if (/\[Interface\]/i.test(text) && /(\[Peer\]|PrivateKey|Endpoint)/i.test(text)) {
      const ep = text.match(/Endpoint\s*=\s*\[?([^\]:\s]+)\]?(?::(\d+))?/i);
      const server = ep ? ep[1] : 'wireguard';
      return { id, name: base, server, port: ep && ep[2] ? ep[2] : '51820', proto: 'wireguard', protocol: 'wireguard', needsAuth: false, hasCreds: false, country: detectCountry(base, server), rawConfig: text };
    }

    const ikev2 = /ikev2|ipsec/i.test(fileName);
    const remote = text.match(/^[ \t]*remote[ \t]+([^\s#;]+)(?:[ \t]+(\d+))?(?:[ \t]+(udp4?|tcp4?|udp6|tcp6|tcp-client))?/mi);
    if (!remote && !ikev2) return { error: 'No "remote" server line found in ' + fileName + '.' };

    const protoLine = text.match(/^[ \t]*proto[ \t]+(\S+)/mi);
    const portLine = text.match(/^[ \t]*port[ \t]+(\d+)/mi);
    const server = remote ? remote[1] : base;
    let port = (remote && remote[2]) || (portLine && portLine[1]) || (ikev2 ? '500' : '1194');
    const proto = ikev2 ? 'ikev2' : ((remote && remote[3]) || (protoLine && protoLine[1]) || 'udp').toLowerCase();

    const nord = /nordvpn\.com/i.test(text + server + fileName);
    if (nord && remote) {
      if (port === '53' || port === '1194' || !remote[2]) { port = '1233'; text = applyNordFixes(text); }
    }

    return {
      id, name: base, server, port, proto,
      protocol: ikev2 ? 'ikev2' : (proto.includes('tcp') ? 'openvpn-tcp' : 'openvpn-udp'),
      needsAuth: /^[ \t]*auth-user-pass/mi.test(text), hasCreds: false,
      country: detectCountry(base, server), rawConfig: text
    };
  }

  function importText(name, content) {
    const p = parseConfig(name, content);
    if (p.error) { toast(p.error); return false; }
    const dup = state.profiles.find(x => x.rawConfig === p.rawConfig);
    if (dup) { state.activeId = dup.id; render(); toast('“' + dup.name + '” is already imported.'); return false; }
    state.profiles.unshift(p);
    state.activeId = p.id;
    saveProfiles();
    addLog('[Config] Imported ' + name + ' (' + p.server + ':' + p.port + ')', 'success');
    toast('Imported ' + p.name);
    render();
    return true;
  }

  async function importFiles(files) {
    const list = Array.from(files).filter(f => /\.(ovpn|conf)$/i.test(f.name));
    if (!list.length) { toast('Choose .ovpn or .conf files.'); return; }
    let added = 0;
    for (const f of list) {
      if (f.size > 2 * 1024 * 1024) { toast(f.name + ' is too large to be a VPN profile.'); continue; }
      try { if (importText(f.name, await f.text())) added++; } catch (e) { toast('Could not read ' + f.name + '.'); }
    }
    if (added) showPage('profiles');
  }

  // ---------------------------------------------------------------- Profiles
  const active = () => state.profiles.find(p => p.id === state.activeId) || null;
  const busy = () => state.status === 'connecting' || state.status === 'connected';
  const protoText = (p) => (p.protocol === 'wireguard' ? 'WireGuard' : p.protocol === 'ikev2' ? 'IKEv2' : p.proto.replace('-client', '').toUpperCase());

  function renderProfiles() {
    const q = $('searchInput').value.trim().toLowerCase();
    const list = state.profiles.filter(p => !q || p.name.toLowerCase().includes(q) || p.server.toLowerCase().includes(q)).sort((a, b) => (b.fav ? 1 : 0) - (a.fav ? 1 : 0));
    const ul = $('profilesList');
    ul.textContent = '';

    const nc = $('navCount');
    nc.hidden = state.profiles.length === 0;
    nc.textContent = state.profiles.length;

    if (!list.length) {
      const li = document.createElement('li');
      li.className = 'empty';
      li.innerHTML = state.profiles.length
        ? '<b>No match</b><span>No profile matches “' + escapeHtml(q) + '”.</span>'
        : '<b>No profiles yet</b><span>Import the .ovpn file from your VPN provider, VPS or router.</span>';
      if (!state.profiles.length) {
        const b = document.createElement('button');
        b.className = 'btn btn-primary'; b.textContent = 'Import file';
        b.addEventListener('click', pickFile);
        li.appendChild(b);
      }
      ul.appendChild(li);
      return;
    }

    list.forEach(p => {
      const isActive = p.id === state.activeId;
      const live = isActive && state.status === 'connected';
      const trying = isActive && state.status === 'connecting';
      const li = document.createElement('li');
      li.className = 'prow' + (isActive ? ' sel' : '') + (live ? ' live' : '');

      li.appendChild(monogram(p));

      const main = document.createElement('button');
      main.className = 'prow-main';
      main.title = 'Select profile';
      const b = document.createElement('b');
      b.textContent = p.name;
      if (live) { const c = document.createElement('span'); c.className = 'chip ok'; c.textContent = 'Connected'; b.appendChild(c); }
      else if (trying) { const c = document.createElement('span'); c.className = 'chip warn'; c.textContent = 'Connecting'; b.appendChild(c); }
      const sm = document.createElement('small');
      sm.textContent = p.server + (p.port ? ':' + p.port : '') + '  ·  ' + protoText(p) + '  ·  ' + (p.needsAuth ? (p.hasCreds ? 'Login saved' : 'Needs login') : (p.protocol === 'wireguard' ? 'Key pair' : 'Certificate'));
      if (state.pinging) { const c = document.createElement('span'); c.className = 'chip ms none'; c.textContent = 'Testing…'; b.appendChild(c); }
      else if (p.id in state.pings) {
        const ms = state.pings[p.id]; const c = document.createElement('span');
        c.className = 'chip ms ' + (ms < 0 ? 'none' : ms < 80 ? '' : ms < 200 ? 'mid' : 'bad');
        c.textContent = ms < 0 ? 'No reply' : ms + ' ms';
        if (ms < 0) c.title = 'The server did not answer ping. Some servers block it, so it may still work.';
        b.appendChild(c);
      }
      main.append(b, sm);
      main.addEventListener('click', () => { if (busy() && !isActive) { toast('Disconnect before switching profile.'); return; } state.activeId = p.id; render(); });
      li.appendChild(main);

      const connectBtn = document.createElement('button');
      connectBtn.className = 'btn ' + (isActive && busy() ? 'btn-secondary' : 'btn-primary');
      connectBtn.textContent = live ? 'Disconnect' : trying ? 'Cancel' : 'Connect';
      connectBtn.addEventListener('click', () => {
        if (isActive && busy()) { disconnect(); return; }
        if (busy()) { toast('Disconnect before switching profile.'); return; }
        state.activeId = p.id; beginConnect(p);
      });
      li.appendChild(connectBtn);

      const fv = iconButton('i-star', p.fav ? 'Remove from favorites' : 'Add to favorites');
      fv.classList.add('fav'); if (p.fav) fv.classList.add('on');
      fv.addEventListener('click', () => { p.fav = !p.fav; saveProfiles(); renderProfiles(); });
      li.appendChild(fv);

      const g = iconButton('i-globe', 'Set country');
      g.addEventListener('click', () => pickCountry(p));
      li.appendChild(g);

      if (p.needsAuth) {
        const k = iconButton('i-key', 'Change saved login');
        k.addEventListener('click', async () => {
          const c = await askCredentials(p, 'Enter the login for this profile. It is stored encrypted on this PC.');
          if (c) { saveCreds(p, c); toast('Login saved.'); render(); }
        });
        li.appendChild(k);
      }
      const d = iconButton('i-trash', 'Delete profile');
      d.classList.add('danger');
      d.addEventListener('click', () => removeProfile(p));
      li.appendChild(d);
      ul.appendChild(li);
    });
  }

  function iconButton(icon, label) {
    const b = document.createElement('button');
    b.className = 'icon-btn'; b.title = label; b.setAttribute('aria-label', label);
    b.innerHTML = '<svg class="ic"><use href="#' + icon + '"/></svg>';
    return b;
  }

  async function removeProfile(p) {
    if (busy() && p.id === state.activeId) { toast('Disconnect before deleting this profile.'); return; }
    const ok = await confirmDialog({ title: 'Delete “' + p.name + '”?', body: 'The profile and its saved login are removed from this PC. Your original .ovpn file is not touched.', ok: 'Delete', danger: true });
    if (!ok) return;
    state.profiles = state.profiles.filter(x => x.id !== p.id);
    if (state.activeId === p.id) state.activeId = state.profiles[0] ? state.profiles[0].id : null;
    send('deleteCredential', { profileId: p.id });
    saveProfiles(); render(); toast('Profile deleted.');
  }

  function saveCreds(p, c) {
    if (c.remember) {
      send('saveCredential', { profileId: p.id, username: c.username, password: c.password });
      p.hasCreds = true; saveProfiles();
    }
  }

  // -------------------------------------------------------- Profile selector
  function closeMenu() { $('pcMenu').hidden = true; $('pcSelect').setAttribute('aria-expanded', 'false'); }
  function toggleMenu() {
    if (busy() || !state.profiles.length) return;
    const menu = $('pcMenu');
    if (!menu.hidden) { closeMenu(); return; }
    menu.textContent = '';
    state.profiles.forEach(p => {
      const o = document.createElement('button');
      o.className = 'pc-opt'; o.setAttribute('role', 'option');
      o.setAttribute('aria-selected', p.id === state.activeId ? 'true' : 'false');
      const t = document.createElement('span'); t.className = 'pc-text';
      const b = document.createElement('b'); b.textContent = p.name;
      const s = document.createElement('small'); s.textContent = p.server + (p.port ? ':' + p.port : '');
      t.append(b, s);
      o.append(monogram(p), t);
      o.addEventListener('click', () => { state.activeId = p.id; closeMenu(); render(); $('pcSelect').focus(); });
      menu.appendChild(o);
    });
    menu.hidden = false;
    $('pcSelect').setAttribute('aria-expanded', 'true');
    const sel = menu.querySelector('[aria-selected="true"]') || menu.firstChild;
    if (sel) sel.focus();
  }

  // -------------------------------------------------------------- Connection
  function primaryAction() {
    const p = active();
    if (!p) { pickFile(); return; }
    if (state.status === 'connected' || state.status === 'connecting') disconnect();
    else beginConnect(p);   // disconnected or blocked
  }

  async function beginConnect(p) {
    if (p.needsAuth && !p.hasCreds) {
      const c = await askCredentials(p);
      if (!c) return;
      saveCreds(p, c);
      startConnect(p, c);
    } else {
      startConnect(p, null);
    }
  }

  function startConnect(p, creds, isRetry) {
    clearTimeout(state.reconnectTimer); state.reconnectTimer = null;
    if (!isRetry) state.retry = 0;
    state.activeId = p.id;
    state.status = 'connecting';
    state.userStop = false;
    state.connectStartedAt = Date.now();
    state.ip = '—'; state.protoLabel = '—';
    resetStats();
    try { localStorage.setItem('ovpnix_last_profile', p.id); } catch (e) {}
    if (tunnelModeFor(p) !== 'full') addLog('[Tunnel] Routing mode: ' + modeLabel(tunnelModeFor(p)) + '.', 'info');
    addLog('[Tunnel] Connecting to ' + p.name + ' (' + p.server + (p.port ? ':' + p.port : '') + ')', 'info');
    send('connect', {
      profileId: p.id, name: p.name, config: p.rawConfig, server: p.server, port: p.port,
      proto: p.proto, protocol: p.protocol, driver: state.settings.driver,
      killSwitch: state.settings.killSwitch, dnsProtection: state.settings.dnsProtection, dnsProvider: state.settings.dnsProvider,
      tunnelMode: tunnelModeFor(p), splitRules: state.settings.splitRules,
      username: creds ? creds.username : '', password: creds ? creds.password : ''
    });
    clearInterval(connectPoll);
    connectPoll = setInterval(() => send('queryStatus'), 2000);
    clearTimeout(connectSlowTimer);
    connectSlowTimer = setTimeout(() => { if (state.status === 'connecting') { render(); } }, 20000);
    render();

    if (!hasHost) {   // browser preview without the Windows host
      setTimeout(() => { if (state.status === 'connecting') onConnected({ assignedIp: '10.8.0.2', proto: 'OpenVPN UDP / Wintun' }); }, 1400);
    }
  }

  function disconnect() {
    clearTimeout(state.reconnectTimer); state.reconnectTimer = null; state.retry = 0;
    state.userStop = true;
    send('disconnect');
    onDisconnected(null);
  }

  function onConnected(info) {
    clearInterval(connectPoll); connectPoll = null; clearTimeout(connectSlowTimer);
    const was = state.status;
    state.retry = 0;
    state.status = 'connected';
    state.startTime = was === 'connected' ? state.startTime : Date.now();
    state.ip = (info && info.assignedIp) || state.ip || 'Connected';
    state.protoLabel = (info && info.proto) || state.protoLabel || 'OpenVPN';
    state.publicIp = null; $('stPublic').textContent = 'Not checked';
    applyIpv6Shield(true);
    clearInterval(uptimeTimer);
    uptimeTimer = setInterval(tick, 1000);
    if (was !== 'connected') toast('Connected. Your traffic now goes through the VPN.');
    render();
  }

  function onDisconnected(reason) {
    const was = state.status;
    recordSession(was);
    clearInterval(connectPoll); connectPoll = null; clearTimeout(connectSlowTimer);
    clearInterval(uptimeTimer); uptimeTimer = null;
    applyIpv6Shield(false);
    const p = active();
    state.startTime = null;
    state.status = reason === 'killswitch_engaged' ? 'blocked' : 'disconnected';
    state.stats.speedIn = state.stats.speedOut = 0;
    state.ip = '—'; state.protoLabel = '—';
    render();

    if (state.userStop && state.status === 'disconnected') {
      if (was !== 'disconnected') { toast('Disconnected.'); addLog('[Tunnel] Disconnected.', 'warn'); }
      state.userStop = false;
      return;
    }
    const authIssue = reason === 'auth_failed' || reason === 'auth_required';
    const willRetry = !authIssue && state.settings.autoReconnect && !!p && !(p.needsAuth && !p.hasCreds) &&
      (was === 'connected' || (state.retry > 0 && (was === 'connecting' || was === 'blocked')));
    if (willRetry) scheduleReconnect(p);
    if (state.status === 'blocked') {
      if (!willRetry) toast('VPN dropped. Kill switch is blocking internet traffic.');
    } else if (reason === 'auth_failed' || reason === 'auth_required') {
      if (p) {
        p.hasCreds = false; saveProfiles(); send('deleteCredential', { profileId: p.id });
        askCredentials(p, reason === 'auth_failed' ? 'The server rejected the username or password. Check them and try again.' : 'This profile needs a username and password.')
          .then(c => { if (c) { saveCreds(p, c); startConnect(p, c); } else render(); });
      }
    } else if (was === 'connecting') {
      if (!willRetry) toast('Could not connect. Open Logs to see why.');
    } else if (was === 'connected') {
      if (!willRetry) toast('The VPN connection ended.');
    }
  }

  function applyIpv6Shield(connected) {
    const p = active();
    const v6server = p && /:/.test(p.server || '') && !/^\d+\.\d+\.\d+\.\d+$/.test(p.server);
    if (connected && state.settings.ipv6Shield && v6server) { addLog('[Shield] IPv6 leak shield skipped: this server uses an IPv6 address.', 'warn'); send('setIpv6Shield', { enabled: false }); return; }
    const splitNone = ['apps', 'only'].includes(tunnelModeFor(p));
    send('setIpv6Shield', { enabled: !!(connected && state.settings.ipv6Shield && !splitNone) });
  }


  // ------------------------------------------------------ Auto-reconnect
  function scheduleReconnect(p) {
    if (state.reconnectTimer) return;
    const delays = [3, 6, 10, 15, 30];
    if (state.retry >= delays.length) {
      state.retry = 0;
      toast('Could not reconnect after ' + delays.length + ' tries. Press Connect to try again.');
      addLog('[Tunnel] Gave up reconnecting after ' + delays.length + ' tries.', 'error');
      return;
    }
    const sec = delays[state.retry]; state.retry++;
    const n = state.retry;
    toast('Connection lost. Reconnecting in ' + sec + ' s (try ' + n + ' of ' + delays.length + ').');
    addLog('[Tunnel] Reconnecting in ' + sec + ' s (try ' + n + ' of ' + delays.length + ').', 'warn');
    state.reconnectTimer = setTimeout(() => {
      state.reconnectTimer = null;
      if (state.userStop || state.status === 'connected' || state.status === 'connecting') return;
      startConnect(p, null, true);
    }, sec * 1000);
  }

  // ----------------------------------------------------------- Sessions
  function loadHistory() { try { const l = JSON.parse(localStorage.getItem('ovpnix_history') || '[]'); return Array.isArray(l) ? l : []; } catch (e) { return []; } }
  function saveHistory(l) { try { localStorage.setItem('ovpnix_history', JSON.stringify(l)); } catch (e) {} }
  function recordSession(was) {
    if (was !== 'connected' || !state.startTime) return;
    const ms = Date.now() - state.startTime;
    if (ms < 5000) return;
    const p = active();
    const l = loadHistory();
    l.unshift({ name: p ? p.name : 'VPN', server: p ? p.server : '', start: state.startTime, ms, down: state.stats.bytesIn, up: state.stats.bytesOut });
    saveHistory(l.slice(0, 30));
    renderHistory();
  }
  function renderHistory() {
    const ul = $('historyList'); if (!ul) return;
    const l = loadHistory();
    ul.textContent = '';
    $('btnClearHistory').hidden = !l.length;
    if (!l.length) { const li = document.createElement('li'); li.className = 'hist-empty'; li.textContent = 'No sessions yet. Sessions longer than 5 seconds are listed here.'; ul.appendChild(li); return; }
    l.forEach(e => {
      const li = document.createElement('li');
      const left = document.createElement('div');
      const b = document.createElement('b'); b.textContent = e.name;
      const sm = document.createElement('small'); sm.style.display = 'block';
      sm.textContent = new Date(e.start).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) + '  ·  ' + e.server;
      left.append(b, sm);
      const right = document.createElement('div'); right.className = 'h-right';
      const d = document.createElement('b'); d.textContent = fmtDuration(e.ms);
      const t = document.createElement('small'); t.style.display = 'block'; t.textContent = '↓ ' + fmtBytes(e.down || 0) + '  ↑ ' + fmtBytes(e.up || 0);
      right.append(d, t);
      li.append(left, right); ul.appendChild(li);
    });
  }

  // ------------------------------------------------------------- Latency
  function pingAll(thenConnect) {
    if (!state.profiles.length) { toast('Import a profile first.'); return; }
    if (state.status === 'connected' || state.status === 'connecting') { toast('Disconnect first, so servers are tested directly and not through the VPN.'); return; }
    if (state.pinging) return;
    state.pinging = true; state.wantFastest = !!thenConnect; state.pings = {};
    $('btnPing').disabled = $('btnFastest').disabled = true;
    $('btnPing').querySelector('span').textContent = 'Testing…';
    renderProfiles();
    const items = state.profiles.map(p => ({ id: p.id, host: p.server, port: p.port, tcp: /tcp/.test(p.proto || '') }));
    if (hasHost) send('pingHosts', { items });
    else setTimeout(() => onPing(items.map(i => ({ id: i.id, ms: 20 + Math.round(Math.random() * 180) }))), 900);
    clearTimeout(pingTimer);
    pingTimer = setTimeout(() => { if (state.pinging) onPing([]); }, 15000);
  }
  function onPing(results) {
    clearTimeout(pingTimer);
    results.forEach(r => { state.pings[r.id] = r.ms; });
    state.profiles.forEach(p => { if (!(p.id in state.pings)) state.pings[p.id] = -1; });
    state.pinging = false;
    $('btnPing').disabled = $('btnFastest').disabled = false;
    $('btnPing').querySelector('span').textContent = 'Test latency';
    renderProfiles();
    if (!state.wantFastest) return;
    state.wantFastest = false;
    const ok = state.profiles.filter(p => state.pings[p.id] > 0 && !(p.needsAuth && !p.hasCreds)).sort((a, b) => state.pings[a.id] - state.pings[b.id]);
    if (!ok.length) { toast('No server answered. Check your internet connection, or the server may block ping.'); return; }
    if (state.status !== 'disconnected' && state.status !== 'blocked') return;
    toast('Fastest: ' + ok[0].name + ' (' + state.pings[ok[0].id] + ' ms). Connecting…');
    beginConnect(ok[0]);
  }

  // ------------------------------------------------------------ Wi-Fi trust
  function pollWifi() { if (hasHost) send('queryWifi'); }
  function renderWifi() {
    const nm = $('wifiName'), btn = $('btnTrustNet'), hint = $('wifiHint');
    if (!nm) return;
    const ssid = state.ssid, trusted = ssid && state.settings.trustedNets.includes(ssid);
    nm.textContent = ssid ? 'Current network: ' + ssid + (trusted ? ' (trusted)' : '') : 'Current network: not on Wi-Fi';
    btn.disabled = !ssid;
    btn.textContent = trusted ? 'Remove from trusted' : 'Trust this network';
    const n = state.settings.trustedNets.length;
    hint.textContent = n ? n + ' trusted network' + (n === 1 ? '' : 's') + ': ' + state.settings.trustedNets.join(', ') : 'Trusted networks (home, office) are skipped. Needs a Wi-Fi adapter.';
  }
  function onWifi(ssid) {
    const prev = state.ssid, first = !state.ssidKnown;
    state.ssid = ssid; state.ssidKnown = true;
    renderWifi();
    if (state.armSilent) { state.armSilent = false; return; }
    if (!state.settings.wifiTrust || !ssid) return;
    if (!first && ssid === prev) return;
    if (state.settings.trustedNets.includes(ssid)) { addLog('[Network] Joined trusted Wi-Fi “' + ssid + '”.', 'info'); return; }
    if (state.status !== 'disconnected') return;
    let last = null; try { last = localStorage.getItem('ovpnix_last_profile'); } catch (e) {}
    const p = state.profiles.find(x => x.id === last) || state.profiles[0];
    if (!p || (p.needsAuth && !p.hasCreds)) { addLog('[Network] Untrusted Wi-Fi “' + ssid + '”, but no profile with a saved login is ready.', 'warn'); return; }
    toast('Untrusted Wi-Fi “' + ssid + '”. Connecting to ' + p.name + '.');
    addLog('[Network] Untrusted Wi-Fi “' + ssid + '”: connecting automatically.', 'info');
    startConnect(p, null);
  }


  // ================================================= Proxy, apps and routing
  const MODE_LABELS = { full: 'everything through the VPN', apps: 'only apps started in ovpnix', only: 'only listed sites and addresses', bypass: 'everything except listed sites and addresses' };
  function modeLabel(m) { return MODE_LABELS[m] || m; }
  function tunnelModeFor(p) {
    const m = state.settings.tunnelMode;
    if (m === 'full') return 'full';
    if (p && p.protocol && !/^openvpn/.test(p.protocol)) return 'full';
    if ((m === 'only' || m === 'bypass') && !state.settings.splitRules.length) return 'full';
    return m;
  }
  function lsGet(k) { try { const v = JSON.parse(localStorage.getItem(k) || '[]'); return Array.isArray(v) ? v : []; } catch (e) { return []; } }
  function lsSet(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { toast('Could not save: storage is full.'); } }
  const PX_DEFAULT_PORT = { http: '8080', https: '443', socks5: '1080' };
  const PX_NAMES = { http: 'HTTP', https: 'HTTPS', socks5: 'SOCKS5' };

  function renderProxyPage() {
    setPTab(state.ptab);
    renderProxyList(); renderProxyStatus(); renderApps(); renderRouting();
    $('sPxSystem').checked = state.settings.proxySystem; $('sPxBypass').checked = state.settings.proxyBypass;
    $('sPxPretest').checked = state.settings.proxyPretest; $('sPxAuto').checked = state.settings.proxyAuto;
  }
  function setPTab(name) {
    state.ptab = name;
    $$('[data-ptab]').forEach(b => { const on = b.dataset.ptab === name; b.classList.toggle('on', on); b.setAttribute('aria-selected', on); });
    $$('[data-ptabpage]').forEach(d => { d.hidden = d.dataset.ptabpage !== name; });
  }

  // ---------- proxy list
  function renderProxyList() {
    const ul = $('proxyList'); ul.textContent = '';
    if (!state.proxies.length) {
      const li = document.createElement('li'); li.className = 'empty';
      li.innerHTML = '<b>No proxies yet</b><span>Add an HTTP, HTTPS or SOCKS5 proxy with its host, port and login.</span>';
      ul.appendChild(li); return;
    }
    state.proxies.forEach(p => {
      const rt = state.proxyRt, live = rt.id === p.id && rt.state === 'connected', trying = rt.id === p.id && rt.state === 'connecting';
      const li = document.createElement('li'); li.className = 'prow' + (live ? ' live' : '');
      li.appendChild(monogram({ name: p.name, country: p.country }));
      const main = document.createElement('div'); main.className = 'prow-main';
      const b = document.createElement('b'); b.textContent = p.name;
      if (live) { const c = document.createElement('span'); c.className = 'chip ok'; c.textContent = 'Connected'; b.appendChild(c); }
      else if (trying) { const c = document.createElement('span'); c.className = 'chip warn'; c.textContent = 'Connecting'; b.appendChild(c); }
      const t = state.pxTests['saved:' + p.id];
      if (t && t.reachable && !t.pending && t.latencyMs) { const c = document.createElement('span'); c.className = 'chip ms'; c.textContent = t.latencyMs + ' ms'; b.appendChild(c); }
      const sm = document.createElement('small');
      sm.textContent = PX_NAMES[p.type] + '  ·  ' + p.host + ':' + p.port + '  ·  ' + (p.user ? 'Login saved' : 'No login');
      main.append(b, sm); li.appendChild(main);

      const cb = document.createElement('button');
      cb.className = 'btn ' + (live || trying ? 'btn-secondary' : 'btn-primary');
      cb.textContent = live ? 'Disconnect' : trying ? 'Cancel' : 'Connect';
      cb.addEventListener('click', () => { if (live || trying) disconnectProxy(); else connectProxy(p); });
      li.appendChild(cb);
      const tb = iconButton('i-activity', 'Test this proxy'); tb.addEventListener('click', () => testSaved(p)); li.appendChild(tb);
      const eb = iconButton('i-settings', 'Edit'); eb.addEventListener('click', () => openPxEditor(p)); li.appendChild(eb);
      const db = iconButton('i-trash', 'Delete'); db.classList.add('danger'); db.addEventListener('click', () => removeProxy(p)); li.appendChild(db);
      ul.appendChild(li);

      if (t && !t.pending) {
        const row = document.createElement('li'); row.className = 'px-test panel';
        renderTestResult(row, t); ul.appendChild(row);
      } else if (t && t.pending) {
        const row = document.createElement('li'); row.className = 'px-test panel'; renderTestResult(row, t); ul.appendChild(row);
      }
    });
  }
  function renderProxyStatus() {
    const rt = state.proxyRt, box = $('pxStatus');
    box.dataset.state = rt.state === 'error' ? 'error' : rt.state;
    $('btnPxDisconnect').hidden = !(rt.state === 'connected' || rt.state === 'connecting');
    if (rt.state === 'connected') {
      $('pxStatusTitle').textContent = 'Connected through ' + rt.label;
      $('pxStatusSub').textContent = rt.systemProxy ? 'Windows sends proxy-aware apps through it. Local proxy 127.0.0.1:' + rt.port + '.' : 'Not set as the Windows proxy. Open apps from the Apps tab, or use 127.0.0.1:' + rt.port + '.';
    } else if (rt.state === 'connecting') {
      $('pxStatusTitle').textContent = state.settings.proxyPretest ? 'Testing the proxy…' : 'Connecting…';
      $('pxStatusSub').textContent = 'Checking login, HTTP, HTTPS and your new address.';
    } else if (rt.state === 'error') {
      $('pxStatusTitle').textContent = 'Could not connect';
      $('pxStatusSub').textContent = rt.error || 'The proxy did not respond.';
    } else {
      $('pxStatusTitle').textContent = 'No proxy connected';
      $('pxStatusSub').textContent = 'Add a proxy, test it, then connect.';
    }
  }

  // ---------- test result card
  function renderTestResult(el, r) {
    el.textContent = '';
    if (r.pending) { const d = document.createElement('div'); d.className = 'px-pending'; d.textContent = 'Testing. This takes a few seconds…'; el.appendChild(d); return; }
    const bad = !r.reachable || r.authOk === false || (!r.http && !r.https);
    const v = document.createElement('div'); v.className = 'px-verdict ' + (bad ? 'bad' : 'ok');
    if (bad) v.textContent = r.error || 'This proxy did not work.';
    else v.textContent = 'Working' + (r.country ? ' · exits in ' + r.country : '') + (r.hidesIp === false ? ' · does not hide your address' : '');
    el.appendChild(v);
    if (!r.reachable) return;
    const dl = document.createElement('dl'); dl.className = 'px-facts';
    const add = (k, val, flag) => {
      if (!val) return;
      const d = document.createElement('div'), dt = document.createElement('dt'), dd = document.createElement('dd');
      dt.textContent = k;
      if (flag && CODES.has(String(flag).toLowerCase())) { const im = document.createElement('img'); im.className = 'px-flag'; im.src = 'flags/' + String(flag).toLowerCase() + '.svg'; im.alt = ''; dd.appendChild(im); }
      dd.appendChild(document.createTextNode(val)); d.append(dt, dd); dl.appendChild(d);
    };
    add('Address websites see', r.exitIp);
    add('Location', [r.city, r.country].filter(Boolean).join(', '), r.countryCode);
    add('Provider', r.isp);
    add('Speed', (r.latencyMs ? r.latencyMs + ' ms to the proxy' : '') + (r.responseMs ? ', ' + r.responseMs + ' ms to load a page' : ''));
    add('Your real address', r.directIp);
    el.appendChild(dl);
    const caps = document.createElement('div'); caps.className = 'px-caps';
    const chip = (label, ok) => { const c = document.createElement('span'); c.className = 'chip ' + (ok ? 'ok' : 'no'); c.textContent = (ok ? '✓ ' : '✕ ') + label; caps.appendChild(c); };
    if (r.hasAuth) chip('Login accepted', r.authOk !== false);
    chip('HTTP', !!r.http); chip('HTTPS', !!r.https);
    if (r.http || r.https) chip('Names resolved by the proxy', r.remoteDns !== false);
    if (r.udp !== null && r.udp !== undefined) chip('UDP', !!r.udp);
    if (r.hidesIp !== null && r.hidesIp !== undefined) chip('Hides your address', !!r.hidesIp);
    el.appendChild(caps);
    if (r.udp === false) { const n = document.createElement('small'); n.className = 'muted'; n.textContent = 'This SOCKS5 proxy does not relay UDP, so calls, games and QUIC will not use it.'; el.appendChild(n); }
  }
  function onProxyTest(tag, r) {
    if (tag === 'editor') {
      const el = $('pxEditorTest'); el.hidden = false; renderTestResult(el, r); $('btnPxTest').disabled = false; $('btnPxTest').textContent = 'Test proxy'; return;
    }
    if (tag.startsWith('saved:') || tag.startsWith('connect:')) {
      const id = tag.split(':')[1];
      state.pxTests['saved:' + id] = r;
      const p = state.proxies.find(x => x.id === id);
      if (p && r.countryCode && r.http !== false) { p.country = String(r.countryCode).toUpperCase(); saveProxies(); }
      if (state.ptab === 'proxy') renderProxyList();
    }
  }
  function saveProxies() { lsSet('ovpnix_proxies', state.proxies.map(p => ({ id: p.id, name: p.name, type: p.type, host: p.host, port: p.port, user: p.user || '', country: p.country || '' }))); }

  // ---------- editor
  function openPxEditor(p) {
    state.editingProxy = p ? p.id : null;
    $('pxEditorTitle').textContent = p ? 'Edit proxy' : 'New proxy';
    $('pxName').value = p ? p.name : ''; $('pxHost').value = p ? p.host : ''; $('pxPort').value = p ? p.port : '';
    $('pxUser').value = p ? (p.user || '') : ''; $('pxPass').value = '';
    $('pxPass').placeholder = p && p.user ? 'Saved. Leave blank to keep it' : '';
    setPxType(p ? p.type : 'http');
    $('pxEditorTest').hidden = true; $('pxEditor').hidden = false; $('pxName').focus();
  }
  function setPxType(t) {
    state.pxType = t;
    $$('[data-ptype]').forEach(b => { const on = b.dataset.ptype === t; b.classList.toggle('on', on); b.setAttribute('aria-pressed', on); });
    $('pxPort').placeholder = PX_DEFAULT_PORT[t];
  }
  function readPxForm(needTypedPass) {
    const host = $('pxHost').value.trim().replace(/^[a-z0-9+.-]+:\/\//i, '').replace(/\/.*$/, '');
    let port = $('pxPort').value.trim() || PX_DEFAULT_PORT[state.pxType];
    const m = host.match(/^(.*):(\d{1,5})$/);
    let h = host; if (m && !host.includes('::') && host.indexOf(':') === host.lastIndexOf(':')) { h = m[1]; if (!$('pxPort').value.trim()) port = m[2]; }
    if (!h) { toast('Enter the proxy host or IP address.'); $('pxHost').focus(); return null; }
    if (!/^\d+$/.test(port) || +port < 1 || +port > 65535) { toast('The port must be a number from 1 to 65535.'); $('pxPort').focus(); return null; }
    const user = $('pxUser').value.trim(), pass = $('pxPass').value;
    if (user && !pass && needTypedPass) { toast('Enter the password for this username.'); $('pxPass').focus(); return null; }
    return { id: state.editingProxy || '', type: state.pxType, host: h, port: String(+port), user, pass };
  }
  function testFromEditor() {
    const f = readPxForm(!state.editingProxy); if (!f) return;
    const el = $('pxEditorTest'); el.hidden = false; renderTestResult(el, { pending: true });
    $('btnPxTest').disabled = true; $('btnPxTest').textContent = 'Testing…';
    send('proxyTest', Object.assign({ tag: 'editor' }, f));
    if (!hasHost) setTimeout(() => onProxyTest('editor', { reachable: true, authOk: true, hasAuth: !!f.user, http: true, https: true, udp: f.type === 'socks5' ? true : null, remoteDns: true, hidesIp: true, exitIp: '203.0.113.45', directIp: '198.51.100.7', country: 'Germany', countryCode: 'DE', city: 'Frankfurt', isp: 'Example Hosting GmbH', latencyMs: 34, responseMs: 210 }), 900);
  }
  function saveProxyFromEditor() {
    const f = readPxForm(!state.editingProxy); if (!f) return;
    const name = $('pxName').value.trim() || (f.host + ':' + f.port);
    let p = state.editingProxy ? state.proxies.find(x => x.id === state.editingProxy) : null;
    if (!p) { p = { id: 'px-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6) }; state.proxies.unshift(p); }
    Object.assign(p, { name, type: f.type, host: f.host, port: f.port, user: f.user });
    if (f.user && f.pass) send('saveCredential', { profileId: 'proxy-' + p.id, username: f.user, password: f.pass });
    if (!f.user) send('deleteCredential', { profileId: 'proxy-' + p.id });
    saveProxies(); $('pxEditor').hidden = true; delete state.pxTests['saved:' + p.id];
    renderProxyList(); toast('Proxy saved.');
  }
  async function removeProxy(p) {
    const ok = await confirmDialog({ title: 'Delete “' + p.name + '”?', body: 'The proxy and its saved login are removed from this PC.', ok: 'Delete', danger: true });
    if (!ok) return;
    if (state.proxyRt.id === p.id && state.proxyRt.state !== 'disconnected') disconnectProxy();
    state.proxies = state.proxies.filter(x => x.id !== p.id);
    send('deleteCredential', { profileId: 'proxy-' + p.id }); saveProxies(); renderProxyList(); toast('Proxy deleted.');
  }
  function testSaved(p) {
    state.pxTests['saved:' + p.id] = { pending: true }; renderProxyList();
    send('proxyTest', { tag: 'saved:' + p.id, id: p.id, type: p.type, host: p.host, port: p.port, user: p.user || '', pass: '' });
    if (!hasHost) setTimeout(() => onProxyTest('saved:' + p.id, { reachable: true, authOk: true, hasAuth: !!p.user, http: true, https: true, udp: p.type === 'socks5' ? false : null, remoteDns: true, hidesIp: true, exitIp: '203.0.113.45', directIp: '198.51.100.7', country: 'Germany', countryCode: 'DE', city: 'Frankfurt', isp: 'Example Hosting GmbH', latencyMs: 34, responseMs: 210 }), 900);
  }

  // ---------- connect / disconnect
  function connectProxy(p) {
    if (state.proxyRt.state === 'connecting') return;
    state.proxyRt = { state: 'connecting', id: p.id, port: 0, systemProxy: false, label: PX_NAMES[p.type] + ' ' + p.host + ':' + p.port };
    state.settings.lastProxy = p.id; saveSettings();
    renderProxyStatus(); renderProxyList();
    send('proxyConnect', { id: p.id, type: p.type, host: p.host, port: p.port, user: p.user || '', systemProxy: state.settings.proxySystem, bypassLocal: state.settings.proxyBypass, pretest: state.settings.proxyPretest });
    if (!hasHost) setTimeout(() => onProxyStatus({ state: 'connected', id: p.id, port: 18080, systemProxy: state.settings.proxySystem, label: state.proxyRt.label }), 1200);
  }
  function disconnectProxy() {
    send('proxyDisconnect');
    state.proxyRt = { state: 'disconnected', id: null, port: 0, systemProxy: false, label: '' };
    renderProxyStatus(); renderProxyList(); renderApps();
  }
  function onProxyStatus(m) {
    if (m.state === 'connected') { state.proxyRt = { state: 'connected', id: m.id, port: m.port, systemProxy: !!m.systemProxy, label: m.label || '' }; toast('Proxy connected.'); }
    else if (m.state === 'connecting') { if (state.proxyRt.state !== 'connecting') state.proxyRt = Object.assign({}, state.proxyRt, { state: 'connecting', id: m.id }); }
    else if (m.state === 'error') { state.proxyRt = { state: 'error', id: null, port: 0, systemProxy: false, label: '', error: m.error }; toast('Proxy not connected: ' + (m.error || 'it did not respond.')); }
    else { state.proxyRt = { state: 'disconnected', id: null, port: 0, systemProxy: false, label: '' }; }
    renderProxyStatus(); renderProxyList(); renderApps();
  }
  function maybeAutoProxy() {
    if (!state.settings.proxyAuto || !state.settings.lastProxy || state.proxyRt.state !== 'disconnected') return;
    const p = state.proxies.find(x => x.id === state.settings.lastProxy);
    if (p) { addLog('[Proxy] Connecting to the last used proxy.', 'info'); connectProxy(p); }
  }

  // ---------- apps
  function onGatewayStatus(m) { state.gateway = { on: m.state === 'on', port: m.port || 0 }; renderApps(); }
  function renderApps() {
    if (!$('appBanner')) return;
    const mode = state.settings.tunnelMode, st = state.status, gw = state.gateway;
    const banner = $('appBanner'), act = $('btnAppBannerAct');
    let title, sub, bs = 'off', actText = '', actTo = '';
    const prof = active();
    if (mode !== 'apps') { title = 'App tunnel is off'; sub = 'Choose “Only apps I start in ovpnix” on the Routing tab, then connect your VPN.'; actText = 'Open Routing'; actTo = 'routing'; }
    else if (prof && prof.protocol && !/^openvpn/.test(prof.protocol)) { title = 'Needs an OpenVPN profile'; sub = 'App tunnel works with OpenVPN profiles only. The selected profile uses another protocol.'; bs = 'error'; }
    else if (st !== 'connected') { title = 'Waiting for the VPN'; sub = 'Connect a profile on Home. The app tunnel starts by itself.'; bs = 'connecting'; }
    else if (!gw.on) { title = 'Starting the app tunnel…'; sub = 'This takes a moment.'; bs = 'connecting'; }
    else { title = 'App tunnel is on'; sub = 'Apps started below use the VPN. Everything else on this PC keeps its normal connection. Local port ' + gw.port + '.'; bs = 'on'; }
    banner.dataset.state = bs; $('appBannerTitle').textContent = title; $('appBannerSub').textContent = sub;
    act.hidden = !actText; act.textContent = actText; act.dataset.to = actTo;
    $('btnGwCheck').disabled = !gw.on;

    const ul = $('appList'); ul.textContent = '';
    if (!state.apps.length) {
      const li = document.createElement('li'); li.className = 'empty';
      li.innerHTML = '<b>No apps yet</b><span>Add a browser or any program, then start it through the VPN or a proxy.</span>';
      ul.appendChild(li); return;
    }
    state.apps.forEach(a => {
      const li = document.createElement('li'); li.className = 'prow';
      li.appendChild(monogram({ name: a.name, country: '' }));
      const main = document.createElement('div'); main.className = 'prow-main';
      const b = document.createElement('b'); b.textContent = a.name;
      const sm = document.createElement('small'); sm.textContent = a.path; sm.title = a.path;
      main.append(b, sm); li.appendChild(main);
      const v = document.createElement('button'); v.className = 'btn btn-primary'; v.textContent = 'Open via VPN'; v.disabled = !gw.on;
      v.title = gw.on ? 'Start this app so its traffic goes through the VPN' : 'Connect the VPN in App tunnel mode first';
      v.addEventListener('click', () => { send('launchApp', { path: a.path, via: 'vpn' }); if (!hasHost) toast('Preview: would start ' + a.name + ' through the VPN.'); });
      const px = document.createElement('button'); px.className = 'btn btn-secondary'; px.textContent = 'Open via proxy'; px.disabled = state.proxyRt.state !== 'connected';
      px.title = px.disabled ? 'Connect a proxy first' : 'Start this app so its traffic goes through the proxy';
      px.addEventListener('click', () => send('launchApp', { path: a.path, via: 'proxy' }));
      li.append(v, px);
      const d = iconButton('i-trash', 'Remove from list'); d.classList.add('danger');
      d.addEventListener('click', () => { state.apps = state.apps.filter(x => x.path !== a.path); lsSet('ovpnix_apps', state.apps); renderApps(); });
      li.appendChild(d); ul.appendChild(li);
    });
  }
  function onAppPicked(m) {
    if (!m.path) return;
    if (state.apps.some(a => a.path.toLowerCase() === m.path.toLowerCase())) { toast('That app is already in the list.'); return; }
    state.apps.push({ name: m.name || m.path, path: m.path }); lsSet('ovpnix_apps', state.apps); renderApps();
  }
  function runGatewayCheck() {
    const el = $('gwResult'); el.hidden = false; el.textContent = ''; const d = document.createElement('div'); d.className = 'px-pending'; d.textContent = 'Checking that traffic leaves through the VPN…'; el.appendChild(d);
    send('gatewayCheck');
    if (!hasHost) setTimeout(() => onGatewayCheck({ ok: true, directIp: '198.51.100.7', tunnelIp: '203.0.113.45' }), 800);
  }
  function onGatewayCheck(r) {
    const el = $('gwResult'); el.hidden = false; el.textContent = '';
    const v = document.createElement('div'); v.className = 'px-verdict ' + (r.ok ? 'ok' : 'bad');
    v.textContent = r.ok ? 'Working. Apps started through the tunnel use a different address than your PC.' : (r.error || 'The app tunnel did not work.');
    el.appendChild(v);
    const dl = document.createElement('dl'); dl.className = 'px-facts';
    [['Your normal address', r.directIp], ['Address through the app tunnel', r.tunnelIp]].forEach(([k, val]) => {
      if (!val) return; const d = document.createElement('div'), dt = document.createElement('dt'), dd = document.createElement('dd'); dt.textContent = k; dd.textContent = val; d.append(dt, dd); dl.appendChild(d);
    });
    if (dl.children.length) el.appendChild(dl);
  }

  // ---------- routing
  function renderRouting() {
    const m = state.settings.tunnelMode;
    $$('#modeList .mode').forEach(b => b.setAttribute('aria-checked', b.dataset.mode === m));
    const needsList = m === 'only' || m === 'bypass';
    $('rulesPanel').hidden = !needsList;
    const ta = $('splitRules'); const want = state.settings.splitRules.join('\n'); if (document.activeElement !== ta && ta.value !== want) ta.value = want;
    const notes = {
      full: 'All traffic uses the VPN. The kill switch and the IPv6 shield work in this mode.',
      apps: 'The kill switch and the IPv6 shield are off in this mode, because they would also block the rest of your PC. OpenVPN profiles only.',
      only: 'The kill switch is off in this mode. Names are looked up with your normal DNS. OpenVPN profiles only.' + (state.settings.splitRules.length ? '' : ' Add at least one entry, or the full tunnel is used.'),
      bypass: 'The kill switch is off in this mode. OpenVPN profiles only.' + (state.settings.splitRules.length ? '' : ' Add at least one entry, or the full tunnel is used.')
    };
    $('modeNote').textContent = notes[m];
  }
  function setTunnelMode(m) {
    if (state.settings.tunnelMode === m) return;
    state.settings.tunnelMode = m; saveSettings(); renderRouting(); renderApps();
    toast(busy() ? 'Reconnect to apply this routing mode.' : 'Routing mode saved. It applies on your next connection.');
  }
  function bindProxy() {
    $$('[data-ptab]').forEach(b => b.addEventListener('click', () => { setPTab(b.dataset.ptab); if (b.dataset.ptab === 'apps') renderApps(); }));
    $('btnPxAdd').addEventListener('click', () => openPxEditor(null));
    $('btnPxCancel').addEventListener('click', () => { $('pxEditor').hidden = true; });
    $('btnPxTest').addEventListener('click', testFromEditor);
    $('btnPxSave').addEventListener('click', saveProxyFromEditor);
    $('btnPxDisconnect').addEventListener('click', disconnectProxy);
    $$('[data-ptype]').forEach(b => b.addEventListener('click', () => { const old = PX_DEFAULT_PORT[state.pxType]; setPxType(b.dataset.ptype); if (!$('pxPort').value || $('pxPort').value === old) $('pxPort').value = ''; }));
    $('sPxSystem').addEventListener('change', e => { state.settings.proxySystem = e.target.checked; saveSettings(); toast('Applies the next time you connect a proxy.'); });
    $('sPxBypass').addEventListener('change', e => { state.settings.proxyBypass = e.target.checked; saveSettings(); toast('Applies the next time you connect a proxy.'); });
    $('sPxPretest').addEventListener('change', e => { state.settings.proxyPretest = e.target.checked; saveSettings(); });
    $('sPxAuto').addEventListener('change', e => { state.settings.proxyAuto = e.target.checked; saveSettings(); });
    $('btnAppAdd').addEventListener('click', () => { if (hasHost) send('pickApp'); else onAppPicked({ name: 'chrome', path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe' }); });
    $('btnGwCheck').addEventListener('click', runGatewayCheck);
    $('btnAppBannerAct').addEventListener('click', e => { const to = e.currentTarget.dataset.to; if (to) { setPTab(to); } });
    $$('#modeList .mode').forEach(b => b.addEventListener('click', () => setTunnelMode(b.dataset.mode)));
    let t = null;
    $('splitRules').addEventListener('input', e => {
      clearTimeout(t);
      t = setTimeout(() => {
        const seen = new Set(); const list = [];
        e.target.value.split(/\r?\n/).map(x => x.trim()).filter(Boolean).forEach(x => { const k = x.toLowerCase(); if (!seen.has(k) && list.length < 200) { seen.add(k); list.push(x.slice(0, 253)); } });
        state.settings.splitRules = list; saveSettings(); renderRouting();
      }, 400);
    });
  }

  function maybeAutoConnect() {
    if (!state.settings.autoConnect || !state.profiles.length) return;
    let last = null;
    try { last = localStorage.getItem('ovpnix_last_profile'); } catch (e) {}
    const p = state.profiles.find(x => x.id === last);
    if (!p || (p.needsAuth && !p.hasCreds)) return;
    addLog('[System] Connecting to the last used profile.', 'info');
    startConnect(p, null);
  }

  function resetStats() {
    const s = state.stats;
    s.bytesIn = s.bytesOut = s.speedIn = s.speedOut = s.peakIn = 0; s.lastAt = 0;
    state.history = Array.from({ length: 60 }, () => ({ down: 0, up: 0 }));
  }

  // --------------------------------------------------------------- Main tick
  function tick() {
    const s = state.stats;
    const fresh = Date.now() - s.lastAt < 2500;
    state.history.shift();
    state.history.push({ down: state.status === 'connected' && fresh ? s.speedIn : 0, up: state.status === 'connected' && fresh ? s.speedOut : 0 });
    renderLive();
  }

  // ------------------------------------------------------------------ Render
  function render() {
    if (state.ptab === 'apps') renderApps();
    const p = active();
    const st = state.status;
    const panel = $('dialPanel');
    panel.dataset.state = st;

    let title, sub, btn;
    if (st === 'connected') { title = 'Protected'; sub = 'Your traffic is going through ' + (p ? p.name : 'the VPN') + '.'; btn = 'Disconnect'; }
    else if (st === 'connecting') {
      title = 'Connecting…';
      sub = Date.now() - state.connectStartedAt > 20000 ? 'Still trying. Open Logs to see what the server is saying.' : 'Opening a tunnel to ' + (p ? p.server : 'the server') + '.';
      btn = 'Cancel';
    }
    else if (st === 'blocked') { title = 'Internet blocked'; sub = 'The tunnel dropped, so the kill switch is holding all traffic until you reconnect.'; btn = 'Reconnect'; }
    else if (!p) { title = 'Not protected'; sub = 'Import a .ovpn file to get started.'; btn = 'Import a profile'; }
    else { title = 'Not protected'; sub = 'Ready to connect to ' + p.name + '.'; btn = 'Connect'; }

    $('dialTitle').textContent = title;
    $('dialSub').textContent = sub;
    $('btnConnectLabel').textContent = btn;
    $('btnConnect').className = 'btn btn-lg ' + (st === 'connected' || st === 'connecting' ? 'btn-secondary' : 'btn-primary');
    $('btnRestore').hidden = st !== 'blocked';
    $('dial').setAttribute('aria-label', btn);
    $('dialTime').hidden = st !== 'connected';

    // Sidebar status
    const side = $('sideStatus');
    side.dataset.state = st;
    $('sideStatusTitle').textContent = st === 'connected' ? 'Protected' : st === 'connecting' ? 'Connecting' : st === 'blocked' ? 'Internet blocked' : 'Not protected';
    $('sideStatusSub').textContent = st === 'connected' || st === 'connecting' ? (p ? p.name : '') : st === 'blocked' ? 'Kill switch active' : 'No tunnel';

    // Profile card
    const sel = $('pcSelect');
    sel.disabled = busy() || !state.profiles.length;
    if (p) {
      const old = $('pcMono');
      const m = monogram(p); m.id = 'pcMono';
      old.replaceWith(m);
      $('pcName').textContent = p.name;
      $('pcServer').textContent = p.server + (p.port ? ':' + p.port : '') + '  ·  ' + protoText(p);
    } else {
      const old = $('pcMono');
      const m = document.createElement('span'); m.className = 'mono'; m.id = 'pcMono'; m.textContent = '—'; old.replaceWith(m);
      $('pcName').textContent = 'No profile yet';
      $('pcServer').textContent = 'Import an .ovpn file to begin';
    }

    $('qKill').checked = state.settings.killSwitch;
    $('qDns').checked = state.settings.dnsProtection;

    placePin(p, st);
    renderProtection();
    renderProfiles();
    renderLive();
  }

  function renderLive() {
    const s = state.stats;
    const on = state.status === 'connected';
    const dur = on && state.startTime ? fmtDuration(Date.now() - state.startTime) : '00:00:00';
    $('dialTime').textContent = dur;
    $('actTime').textContent = dur;

    const down = on ? fmtSpeed(s.speedIn) : '0 KB/s', up = on ? fmtSpeed(s.speedOut) : '0 KB/s';
    $('homeDown').textContent = down; $('homeUp').textContent = up;
    $('actDown').textContent = down; $('actUp').textContent = up;

    $('stIp').textContent = on ? state.ip : '—';
    $('stProto').textContent = on ? state.protoLabel : '—';
    $('stData').textContent = on ? fmtBytes(s.bytesIn + s.bytesOut) : '0 B';
    $('actTotalDown').textContent = fmtBytes(s.bytesIn);
    $('actTotalUp').textContent = fmtBytes(s.bytesOut);
    $('actPeak').textContent = fmtSpeed(s.peakIn);

    drawCharts();
  }


  // ------------------------------------------------------------------- Map pin
  const GEO = { US: [39, -98], GB: [54, -2], DE: [51, 10], NL: [52.2, 5.3], SG: [1.35, 103.8], CA: [56, -106], FR: [46.6, 2.4], JP: [36, 138], AU: [-25, 134], IN: [21, 78], BD: [23.7, 90.4], CH: [46.8, 8.2], SE: [62, 15], NO: [61, 9], FI: [64, 26], PL: [52, 19], TR: [39, 35], ES: [40, -3.7], IT: [42.5, 12.5], BR: [-10, -52], KR: [36.5, 127.8], AE: [24, 54], ZA: [-29, 24], KW: [29.3, 47.5], HK: [22.3, 114.2], IE: [53.3, -8], AT: [47.5, 14.5], BE: [50.6, 4.6], DK: [56, 10], CZ: [49.8, 15.5], RO: [45.9, 25], UA: [49, 32], MX: [23, -102], AR: [-34, -64], NZ: [-41, 174], PT: [39.5, -8], SA: [24, 45], IL: [31.5, 34.8], MY: [4, 102], ID: [-2, 118], TH: [15, 101], VN: [16, 107], PH: [12, 122], PK: [30, 70], EG: [26, 30], TW: [23.7, 121] };
  function placePin(p, st) {
    const g = $('mapPin');
    const c = p && p.country && GEO[p.country];
    if (!c) { g.setAttribute('hidden', ''); return; }
    const x = (c[1] + 180) / 360 * 1000, y = (84 - c[0]) / 142 * 394.44;
    g.setAttribute('transform', 'translate(' + x.toFixed(1) + ' ' + y.toFixed(1) + ')');
    g.removeAttribute('hidden');
  }

  // ------------------------------------------------------------- Dial ticks
  function buildTicks() {
    const g = $('dialTicks'); const N = 72; const ns = 'http://www.w3.org/2000/svg';
    for (let i = 0; i < N; i++) {
      const a = (i / N) * Math.PI * 2 - Math.PI / 2;
      const long = i % 6 === 0;
      const r1 = long ? 119 : 123, r2 = 133;
      const l = document.createElementNS(ns, 'line');
      l.setAttribute('class', 'tick');
      l.setAttribute('x1', (140 + Math.cos(a) * r1).toFixed(2)); l.setAttribute('y1', (140 + Math.sin(a) * r1).toFixed(2));
      l.setAttribute('x2', (140 + Math.cos(a) * r2).toFixed(2)); l.setAttribute('y2', (140 + Math.sin(a) * r2).toFixed(2));
      l.style.transitionDelay = (i * 9) + 'ms';   // the ring lights up clockwise when the tunnel comes up
      g.appendChild(l);
    }
  }

  // ------------------------------------------------------------------ Charts
  function css(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }

  function drawChart(canvas) {
    if (!canvas || canvas.offsetParent === null) return;
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (!w || !h) return;
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) { canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr); }
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const hist = state.history;
    const max = niceMax(Math.max(100, ...hist.map(d => Math.max(d.down, d.up))));
    const padT = 14, padB = 4;
    const ch = h - padT - padB;
    const step = w / (hist.length - 1);
    const line = css('--line-soft'), muted = css('--faint');

    ctx.lineWidth = 1; ctx.strokeStyle = line; ctx.fillStyle = muted; ctx.font = '11px "Segoe UI", sans-serif';
    for (let i = 0; i <= 2; i++) {
      const y = Math.round(padT + (ch * i) / 2) + .5;
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
    }
    ctx.textBaseline = 'top'; ctx.fillText(fmtSpeed(max), 2, 0);

    const series = (key, color) => {
      const pts = hist.map((d, i) => [i * step, padT + ch - (d[key] / max) * ch]);
      ctx.beginPath(); ctx.moveTo(pts[0][0], pts[0][1]);
      for (let i = 1; i < pts.length; i++) {
        const mx = (pts[i - 1][0] + pts[i][0]) / 2, my = (pts[i - 1][1] + pts[i][1]) / 2;
        ctx.quadraticCurveTo(pts[i - 1][0], pts[i - 1][1], mx, my);
      }
      ctx.lineTo(pts[pts.length - 1][0], pts[pts.length - 1][1]);
      ctx.lineWidth = 2; ctx.strokeStyle = color; ctx.lineJoin = 'round'; ctx.stroke();
      ctx.lineTo(w, padT + ch); ctx.lineTo(0, padT + ch); ctx.closePath();
      const g = ctx.createLinearGradient(0, padT, 0, padT + ch);
      g.addColorStop(0, color + '44'); g.addColorStop(1, color + '00');
      ctx.fillStyle = g; ctx.fill();
    };
    series('down', css('--down'));
    series('up', css('--up'));

    if (state.status !== 'connected') {
      ctx.fillStyle = muted; ctx.textAlign = 'center'; ctx.textBaseline = 'middle'; ctx.font = '13px "Segoe UI", sans-serif';
      ctx.fillText('Connect to see live traffic', w / 2, h / 2); ctx.textAlign = 'left';
    }
  }
  function niceMax(v) { const p = Math.pow(10, Math.floor(Math.log10(v))); const n = v / p; return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p; }
  function drawCharts() {
    if ($$('[data-page="home"]')[0].hidden === false) drawChart($('homeChart'));
    if ($$('[data-page="activity"]')[0].hidden === false) drawChart($('actChart'));
  }


  // -------------------------------------------------------------- Protection
  const FILTERING = { 'cloudflare-security': 'malware', adguard: 'ads and trackers', 'cloudflare-family': 'malware and adult sites' };
  function setChip(id, on, onText, offText) {
    const c = $(id); c.textContent = on ? onText : offText;
    c.className = 'chip' + (on ? ' ok' : '');
  }
  function renderProtection() {
    const s = state.settings, up = state.status === 'connected';
    const filt = s.dnsProtection && FILTERING[s.dnsProvider];
    const layers = [up, up && s.killSwitch, up && s.dnsProtection && s.dnsProvider !== 'server', up && s.ipv6Shield, up && !!filt];
    const n = layers.filter(Boolean).length;
    setChip('chTunnel', up, 'Active', state.status === 'connecting' ? 'Connecting' : 'Off');
    setChip('chKill', s.killSwitch, up ? 'Active' : 'Armed', 'Off');
    setChip('chDns', s.dnsProtection, up ? 'Active' : 'Armed', 'Off');
    setChip('chV6', s.ipv6Shield, up ? 'Active' : 'Armed', 'Off');
    setChip('chFilter', !!filt, up ? 'Active' : 'Armed', 'Off');
    $('dnsNote').textContent = filt ? 'Blocks ' + FILTERING[s.dnsProvider] + ' at the DNS level.' : 'Pick a filtering resolver to also block malware, ads or adult sites at the DNS level.';
    $('sDnsProvider').disabled = !s.dnsProtection;
    $('shieldCard').dataset.level = String(n);
    $$('#shieldMeter i').forEach((el, i) => el.classList.toggle('on', i < n));
    $('shieldTitle').textContent = n + ' of 5 layers active';
    $('shieldSub').textContent = !up ? 'Layers marked Armed switch on as soon as you connect.' : n >= 4 ? 'Strong protection. Run a leak test to confirm.' : n >= 3 ? 'Good protection. Turn on the remaining layers for the best result.' : 'Basic protection. Turn on more layers below.';
  }

  let leakBusy = false;
  function leakSet(id, kind, text) { $(id).dataset.kind = kind; $(id + 't').textContent = text; }
  function withTimeout(promise, ms) { return Promise.race([promise, new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), ms))]); }
  async function webrtcAddresses() {
    const found = new Set();
    const pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });
    pc.createDataChannel('x');
    pc.onicecandidate = (e) => { if (e.candidate) { const m = /(?:^|\s)((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]{6,})\s+\d+\s+typ\s+(\w+)/i.exec(e.candidate.candidate); if (m && m[2] === 'srflx') found.add(m[1]); } };
    await pc.setLocalDescription(await pc.createOffer());
    await new Promise(res => { const t = setTimeout(res, 3500); pc.onicegatheringstatechange = () => { if (pc.iceGatheringState === 'complete') { clearTimeout(t); res(); } }; });
    pc.close();
    return Array.from(found);
  }
  async function runLeakTest() {
    if (leakBusy) return; leakBusy = true;
    const btn = $('btnLeak'); btn.disabled = true;
    ['lkV4', 'lkV6', 'lkRtc'].forEach(i => leakSet(i, 'run', 'Testing…'));
    $('leakStage').textContent = 'Testing…';
    const up = state.status === 'connected';
    let v4 = null;
    try {
      const r = await withTimeout(fetch('https://api.ipify.org?format=json', { cache: 'no-store' }).then(x => x.json()), 6000);
      v4 = r.ip;
      if (!up) { state.directIp = v4; leakSet('lkV4', 'info', v4 + '. This is your direct address, because the VPN is off.'); }
      else if (state.directIp && v4 === state.directIp) leakSet('lkV4', 'bad', v4 + '. Same as your direct address, so traffic may not be using the tunnel.');
      else leakSet('lkV4', 'ok', v4 + (state.directIp ? '. Different from your direct address (' + state.directIp + ').' : '. Test once while disconnected to compare.'));
    } catch (e) { leakSet('lkV4', 'info', 'Could not reach the test server.'); }
    try {
      const r = await withTimeout(fetch('https://api6.ipify.org?format=json', { cache: 'no-store' }).then(x => x.json()), 5000);
      leakSet('lkV6', up ? 'bad' : 'info', r.ip + (up ? '. Your IPv6 address is reachable and may bypass the VPN. Turn on the IPv6 leak shield.' : '. Your direct IPv6 address.'));
    } catch (e) { leakSet('lkV6', 'ok', 'No IPv6 address is reachable. Nothing to leak.'); }
    try {
      const addrs = await webrtcAddresses();
      if (!addrs.length) leakSet('lkRtc', 'ok', 'No address revealed.');
      else {
        const other = addrs.filter(a => a !== v4);
        if (up && other.length) leakSet('lkRtc', 'bad', 'Reveals ' + other.join(', ') + ', which differs from the VPN address.');
        else leakSet('lkRtc', up ? 'ok' : 'info', 'Reveals ' + addrs.join(', ') + (up ? ', which matches the VPN address.' : '.'));
      }
    } catch (e) { leakSet('lkRtc', 'info', 'WebRTC is unavailable here.'); }
    $('leakStage').textContent = 'Finished at ' + clock() + (up ? ' (VPN on)' : ' (VPN off)');
    btn.disabled = false; leakBusy = false;
  }

  // ------------------------------------------------------------------- Tools
  async function fetchTrace() {
    const r = await fetch('https://www.cloudflare.com/cdn-cgi/trace', { cache: 'no-store' });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const kv = {};
    (await r.text()).split('\n').forEach(l => { const i = l.indexOf('='); if (i > 0) kv[l.slice(0, i)] = l.slice(i + 1).trim(); });
    return kv;
  }
  function countryName(code) { try { return new Intl.DisplayNames(['en'], { type: 'region' }).of(code); } catch (e) { return code; } }

  let ipBusy = false;
  async function checkIp() {
    if (ipBusy) return; ipBusy = true;
    $('btnIp').disabled = true; $('btnCheckIpHome').disabled = true;
    $('ipStage').textContent = 'Checking…'; $('stPublic').textContent = 'Checking…';
    try {
      const kv = await fetchTrace();
      const connected = state.status === 'connected';
      if (!connected) state.directIp = kv.ip;
      state.publicIp = kv.ip;
      $('ipAddr').textContent = kv.ip || '—';
      $('ipCountry').textContent = kv.loc ? countryName(kv.loc) : '—';
      $('stPublic').textContent = kv.ip || '—';
      const v = $('ipVerdict');
      v.hidden = false; v.className = 'verdict';
      if (!connected) { v.textContent = 'This is your direct address, without the VPN.'; }
      else if (state.directIp && kv.ip !== state.directIp) { v.className = 'verdict ok'; v.textContent = 'Different from your direct address (' + state.directIp + '). Websites see the VPN server.'; }
      else if (state.directIp) { v.className = 'verdict warn'; v.textContent = 'Same as your direct address. Traffic may not be using the tunnel. Check the logs.'; }
      else { v.textContent = 'Check once while disconnected to compare against your direct address.'; }
      $('ipStage').textContent = 'Checked at ' + clock();
    } catch (e) {
      $('ipStage').textContent = 'Could not reach Cloudflare.';
      $('stPublic').textContent = 'Unavailable';
      toast('Could not check your IP. Are you online?');
    } finally { ipBusy = false; $('btnIp').disabled = false; $('btnCheckIpHome').disabled = false; }
  }

  let speedAbort = null;
  const SPEED = 'https://speed.cloudflare.com/__down';
  async function runSpeedTest() {
    if (speedAbort) { speedAbort.abort(); return; }
    const ac = new AbortController(); speedAbort = ac;
    const sig = ac.signal;
    const btn = $('btnSpeed'); btn.textContent = 'Cancel';
    const bar = $('speedProgress'); bar.hidden = false;
    const setBar = (f) => { bar.firstElementChild.style.width = Math.round(f * 100) + '%'; };
    ['stPing', 'stJitter', 'stDown', 'stUp'].forEach(i => { $(i).textContent = '—'; });
    try {
      // 1. latency
      $('speedStage').textContent = 'Measuring latency…'; setBar(.03);
      await fetch(SPEED + '?bytes=0&r=' + Math.random(), { cache: 'no-store', signal: sig }).then(r => r.text());
      const pings = [];
      for (let i = 0; i < 8; i++) {
        const t = performance.now();
        await fetch(SPEED + '?bytes=0&r=' + Math.random(), { cache: 'no-store', signal: sig }).then(r => r.text());
        pings.push(performance.now() - t);
        setBar(.03 + (i + 1) * .01);
      }
      const med = pings.slice().sort((a, b) => a - b)[Math.floor(pings.length / 2)];
      let jit = 0; for (let i = 1; i < pings.length; i++) jit += Math.abs(pings[i] - pings[i - 1]); jit /= pings.length - 1;
      $('stPing').textContent = Math.round(med) + ' ms'; $('stJitter').textContent = jit.toFixed(1) + ' ms';

      // 2. download
      $('speedStage').textContent = 'Measuring download…';
      const dl = await timedTransfer(sig, 8000, async (onBytes, stop) => {
        while (performance.now() < stop && !sig.aborted) {
          const r = await fetch(SPEED + '?bytes=25000000&r=' + Math.random(), { cache: 'no-store', signal: sig });
          const reader = r.body.getReader();
          for (;;) { const { done, value } = await reader.read(); if (done) break; onBytes(value.length); if (performance.now() >= stop) { reader.cancel(); break; } }
        }
      }, (f, mbps) => { setBar(.12 + f * .5); $('stDown').textContent = mbps.toFixed(1) + ' Mbps'; });
      $('stDown').textContent = dl.toFixed(1) + ' Mbps';

      // 3. upload
      $('speedStage').textContent = 'Measuring upload…';
      const blob = new Blob([new Uint8Array(2 * 1024 * 1024)]);
      const ul = await timedTransfer(sig, 6000, async (onBytes, stop) => {
        while (performance.now() < stop && !sig.aborted) {
          await fetch('https://speed.cloudflare.com/__up', { method: 'POST', body: blob, cache: 'no-store', signal: sig });
          onBytes(blob.size);
        }
      }, (f, mbps) => { setBar(.62 + f * .38); $('stUp').textContent = mbps.toFixed(1) + ' Mbps'; });
      $('stUp').textContent = ul.toFixed(1) + ' Mbps';
      $('speedStage').textContent = 'Finished at ' + clock() + (state.status === 'connected' ? ' (through the VPN)' : ' (direct connection)');
    } catch (e) {
      $('speedStage').textContent = sig.aborted ? 'Cancelled.' : 'Could not reach Cloudflare.';
      if (!sig.aborted) toast('Speed test failed. Are you online?');
    } finally {
      speedAbort = null; btn.textContent = 'Start test'; setBar(0); bar.hidden = true;
    }
  }
  // Runs 3 parallel workers for `ms`, ignores the first second (ramp-up) and returns Mbps.
  async function timedTransfer(sig, ms, worker, progress) {
    const t0 = performance.now(), stop = t0 + ms;
    let total = 0, markAt = 0, markBytes = 0;
    const onBytes = (n) => {
      total += n;
      const now = performance.now();
      if (!markAt && now - t0 > 1000) { markAt = now; markBytes = total; }
      if (markAt && now - markAt > 150) progress(Math.min(1, (now - t0) / ms), ((total - markBytes) * 8) / 1e6 / ((now - markAt) / 1000));
    };
    try { await Promise.all([worker(onBytes, stop), worker(onBytes, stop), worker(onBytes, stop)]); }
    catch (e) { if (sig.aborted) throw e; if (!markAt) throw e; }
    const end = performance.now();
    if (!markAt) { markAt = t0; markBytes = 0; }
    return ((total - markBytes) * 8) / 1e6 / Math.max(0.5, (end - markAt) / 1000);
  }

  // -------------------------------------------------------------------- Logs
  function normLevel(l) { l = String(l || 'info').toLowerCase(); return l === 'warning' ? 'warn' : (['success', 'warn', 'error'].includes(l) ? l : 'info'); }
  function addLog(text, level) {
    const e = { t: clock(), text, level: normLevel(level) };
    state.logs.push(e);
    if (state.logs.length > 1500) state.logs.splice(0, state.logs.length - 1500);
    const page = $$('[data-page="logs"]')[0];
    if (!page.hidden && matchLog(e)) appendLogLine(e, true);
  }
  const matchLog = (e) => (state.logLevel === 'all' || (state.logLevel === 'warn' ? e.level === 'warn' || e.level === 'error' : e.level === 'error')) && (!state.logFilter || e.text.toLowerCase().includes(state.logFilter));
  function appendLogLine(e, stick) {
    const box = $('logBox');
    const empty = box.querySelector('.log-empty'); if (empty) empty.remove();
    const near = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
    const row = document.createElement('div'); row.className = 'll ' + e.level;
    const t = document.createElement('time'); t.textContent = e.t;
    const s = document.createElement('span'); s.textContent = e.text;
    row.append(t, s); box.appendChild(row);
    if (stick && near) box.scrollTop = box.scrollHeight;
  }
  function renderLogs() {
    const box = $('logBox'); box.textContent = '';
    const rows = state.logs.filter(matchLog);
    if (!rows.length) { const d = document.createElement('div'); d.className = 'log-empty'; d.textContent = state.logs.length ? 'No lines match this filter.' : 'Nothing logged yet. Connect to a profile to see engine output.'; box.appendChild(d); return; }
    rows.forEach(e => appendLogLine(e, false));
    box.scrollTop = box.scrollHeight;
  }
  const logText = () => state.logs.map(l => '[' + l.t + '] [' + l.level.toUpperCase() + '] ' + l.text).join('\r\n');

  function copyText(text) {
    const done = () => toast('Copied to clipboard.');
    if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(done, fallback); } else fallback();
    function fallback() { const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); done(); } catch (e) { toast('Could not copy.'); } ta.remove(); }
  }

  // ---------------------------------------------------------------- Settings
  function applyTheme() {
    let t = state.settings.theme;
    if (t === 'system') t = window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', t);
    $$('[data-theme-pick]').forEach(b => b.classList.toggle('on', b.dataset.themePick === state.settings.theme));
    drawCharts();
  }
  function syncSettingsUi() {
    const s = state.settings;
    $('sKill').checked = s.killSwitch; $('qKill').checked = s.killSwitch;
    $('sDns').checked = s.dnsProtection; $('qDns').checked = s.dnsProtection;
    $('sDnsProvider').value = s.dnsProvider; $('sDnsProvider').disabled = !s.dnsProtection;
    $('sDriver').value = s.driver;
    $('sIpv6').checked = s.ipv6Shield;
    $('sAutoReconnect').checked = s.autoReconnect; $('sWifi').checked = s.wifiTrust;
    renderWifi();
    $('sAutoStart').checked = s.autoStart; $('sAutoConnect').checked = s.autoConnect; $('sTray').checked = s.closeToTray;
    applyTheme();
  }
  function setSetting(key, val, note) {
    state.settings[key] = val; saveSettings(); syncSettingsUi();
    if (key === 'killSwitch') send('setKillSwitch', { enabled: val });
    if (key === 'ipv6Shield' && state.status === 'connected') applyIpv6Shield(true);
    if (note) toast(note);
  }
  const NEXT = 'Applies on your next connection.';

  // -------------------------------------------------------------------- Init
  function pickFile() { $('fileInput').click(); }

  function bind() {
    $$('[data-nav]').forEach(b => b.addEventListener('click', () => showPage(b.dataset.nav)));
    $$('[data-url]').forEach(b => b.addEventListener('click', () => send('openUrl', { url: b.dataset.url })));

    // window chrome
    $('btnMin').addEventListener('click', () => send('windowMinimize'));
    $('btnMax').addEventListener('click', () => send('windowMaximize'));
    $('btnClose').addEventListener('click', () => send('windowClose'));
    const tb = $('titlebar');
    tb.addEventListener('mousedown', (e) => { if (e.button === 0 && !e.target.closest('button') && e.detail < 2) send('windowDrag'); });
    tb.addEventListener('dblclick', (e) => { if (!e.target.closest('button')) send('windowMaximize'); });
    $$('.rz').forEach(r => r.addEventListener('mousedown', (e) => { if (e.button === 0) send('windowResize', { edge: r.dataset.edge }); }));

    // connection
    $('btnConnect').addEventListener('click', primaryAction);
    $('dial').addEventListener('click', primaryAction);
    $('btnRestore').addEventListener('click', () => { state.userStop = true; send('disconnect'); onDisconnected(null); toast('Internet restored.'); });
    $('pcSelect').addEventListener('click', toggleMenu);
    document.addEventListener('mousedown', (e) => { if (!e.target.closest('#pcMenu') && !e.target.closest('#pcSelect')) closeMenu(); });
    $('btnImportHome').addEventListener('click', pickFile);
    $('btnImportPage').addEventListener('click', pickFile);

    // import
    $('fileInput').addEventListener('change', (e) => { importFiles(e.target.files); e.target.value = ''; });
    const dz = $('dropZone');
    dz.addEventListener('click', pickFile);
    dz.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pickFile(); } });
    let depth = 0;
    const hasFiles = (e) => e.dataTransfer && Array.from(e.dataTransfer.types || []).includes('Files');
    window.addEventListener('dragenter', (e) => { if (!hasFiles(e)) return; e.preventDefault(); depth++; $('dropVeil').hidden = false; });
    window.addEventListener('dragover', (e) => { if (hasFiles(e)) e.preventDefault(); });
    window.addEventListener('dragleave', (e) => { if (!hasFiles(e)) return; depth = Math.max(0, depth - 1); if (!depth) $('dropVeil').hidden = true; });
    window.addEventListener('drop', (e) => { if (!hasFiles(e)) return; e.preventDefault(); depth = 0; $('dropVeil').hidden = true; importFiles(e.dataTransfer.files); });
    $('searchInput').addEventListener('input', renderProfiles);

    // tools
    $('btnIp').addEventListener('click', checkIp);
    $('btnCheckIpHome').addEventListener('click', checkIp);
    $('btnSpeed').addEventListener('click', runSpeedTest);

    // quick toggles + settings
    $('qKill').addEventListener('change', (e) => setSetting('killSwitch', e.target.checked));
    $('qDns').addEventListener('change', (e) => setSetting('dnsProtection', e.target.checked, busy() ? NEXT : null));
    $('sKill').addEventListener('change', (e) => setSetting('killSwitch', e.target.checked));
    $('sIpv6').addEventListener('change', (e) => setSetting('ipv6Shield', e.target.checked));
    $('btnLeak').addEventListener('click', runLeakTest);
    $('sDns').addEventListener('change', (e) => setSetting('dnsProtection', e.target.checked, busy() ? NEXT : null));
    $('sDnsProvider').addEventListener('change', (e) => setSetting('dnsProvider', e.target.value, busy() ? NEXT : null));
    $('sDriver').addEventListener('change', (e) => setSetting('driver', e.target.value, busy() ? NEXT : null));
    $('sAutoStart').addEventListener('change', (e) => setSetting('autoStart', e.target.checked));
    $('sAutoConnect').addEventListener('change', (e) => setSetting('autoConnect', e.target.checked));
    $('sTray').addEventListener('change', (e) => setSetting('closeToTray', e.target.checked));
    $('sAutoReconnect').addEventListener('change', (e) => setSetting('autoReconnect', e.target.checked));
    $('sWifi').addEventListener('change', (e) => {
      setSetting('wifiTrust', e.target.checked);
      if (e.target.checked) { state.armSilent = true; pollWifi(); toast('Untrusted Wi-Fi protection is on. Trust your home network below to skip it.'); }
    });
    $('btnTrustNet').addEventListener('click', () => {
      const ssid = state.ssid; if (!ssid) return;
      const l = state.settings.trustedNets.slice(), i = l.indexOf(ssid);
      if (i >= 0) l.splice(i, 1); else l.push(ssid);
      state.settings.trustedNets = l; saveSettings(); renderWifi();
    });
    $('btnPing').addEventListener('click', () => pingAll(false));
    $('btnFastest').addEventListener('click', () => pingAll(true));
    $('btnClearHistory').addEventListener('click', () => { saveHistory([]); renderHistory(); });
    $$('[data-theme-pick]').forEach(b => b.addEventListener('click', () => setSetting('theme', b.dataset.themePick)));
    $('btnReset').addEventListener('click', async () => {
      if (!(await confirmDialog({ title: 'Reset settings?', body: 'All options return to their defaults. Your profiles are kept.', ok: 'Reset' }))) return;
      state.settings = Object.assign({}, DEFAULTS); saveSettings(); send('setKillSwitch', { enabled: true }); syncSettingsUi(); render(); toast('Settings reset.');
    });
    window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => { if (state.settings.theme === 'system') applyTheme(); });

    // logs
    $('logFilter').addEventListener('input', (e) => { state.logFilter = e.target.value.trim().toLowerCase(); renderLogs(); });
    $$('[data-level]').forEach(b => b.addEventListener('click', () => { state.logLevel = b.dataset.level; $$('[data-level]').forEach(x => x.classList.toggle('on', x === b)); renderLogs(); }));
    $('btnCopyLogs').addEventListener('click', () => copyText(logText()));
    $('btnClearLogs').addEventListener('click', () => { state.logs = []; renderLogs(); });
    $('btnExportLogs').addEventListener('click', () => {
      if (!state.logs.length) { toast('There is nothing to export yet.'); return; }
      const name = 'ovpnix-log-' + new Date().toISOString().slice(0, 10) + '.txt';
      if (hasHost) { send('saveFile', { name, content: logText() }); return; }
      const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([logText()], { type: 'text/plain' })); a.download = name; a.click();
    });

    window.addEventListener('resize', drawCharts);
    // Keep Backspace / F5 / Ctrl+R from doing browser things
    document.addEventListener('keydown', (e) => { if ((e.key === 'F5') || (e.ctrlKey && (e.key === 'r' || e.key === 'R'))) e.preventDefault(); });
  }

  function escapeHtml(s) { return String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c])); }

  function init() {
    loadSettings();
    loadProfiles();
    state.proxies = lsGet('ovpnix_proxies'); state.apps = lsGet('ovpnix_apps');
    buildTicks();
    bind();
    bindProxy();
    setupDialog();
    syncSettingsUi();
    $('main').classList.add('is-home');
    addLog('[System] ovpnix is ready.', 'info');
    render();
    setInterval(tick, 1000);
    setupBridge();
    if (!hasHost) { state.autoConnectDone = true; }
  }

  init();
})();
