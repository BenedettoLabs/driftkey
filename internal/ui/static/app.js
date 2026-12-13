(function () {
  'use strict';

  var TOKEN_KEY = 'driftkey-token';
  var PROP_ATTRS = ['value', 'checked', 'disabled', 'type', 'placeholder', 'hidden', 'open'];
  var SAFE_ATTRS = ['title', 'role', 'id', 'for', 'name', 'autocomplete', 'spellcheck', 'scope', 'colspan'];

  // ---------- helpers ----------

  function el(tag, attrs) {
    var n = document.createElement(tag);
    var a = attrs || {};
    Object.keys(a).forEach(function (k) {
      var v = a[k];
      if (v === null || v === undefined || v === false) return;
      if (k === 'class') n.className = v;
      else if (k === 'text') n.textContent = v;
      else if (k.indexOf('on') === 0 && typeof v === 'function') n.addEventListener(k.slice(2), v);
      else if (PROP_ATTRS.indexOf(k) >= 0) n[k] = v;
      else if (SAFE_ATTRS.indexOf(k) >= 0 || k.indexOf('aria-') === 0) n.setAttribute(k, String(v));
    });
    for (var i = 2; i < arguments.length; i++) appendChild(n, arguments[i]);
    return n;
  }

  function appendChild(parent, c) {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) c.forEach(function (x) { appendChild(parent, x); });
    else if (c instanceof Node) parent.appendChild(c);
    else parent.appendChild(document.createTextNode(String(c)));
  }

  function clear(n) { n.innerHTML = ''; }
  function $(id) { return document.getElementById(id); }

  var token = null;

  function initToken() {
    var m = /(?:^#|&)token=([^&]*)/.exec(location.hash || '');
    if (m) {
      try { sessionStorage.setItem(TOKEN_KEY, decodeURIComponent(m[1])); } catch (e) { /* ignore */ }
      history.replaceState(null, '', location.pathname);
    }
    try { token = sessionStorage.getItem(TOKEN_KEY); } catch (e) { token = null; }
  }

  function api(path, opts) {
    var o = opts || {};
    var headers = { 'X-Driftkey-Token': token || '' };
    var init = { method: o.method || 'GET', headers: headers };
    if (o.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(o.body);
    }
    return fetch(path, init).then(function (res) {
      return res.text().then(function (txt) {
        var data = null;
        try { data = txt ? JSON.parse(txt) : null; } catch (e) { data = null; }
        if (!res.ok) {
          var err = new Error((data && data.error) || ('Request failed (HTTP ' + res.status + ')'));
          err.status = res.status;
          throw err;
        }
        return data;
      });
    });
  }

  function showAuthScreen() {
    $('app').hidden = true;
    var msg = $('auth-message');
    clear(msg);
    appendChild(msg, ['This page needs the private link that ', el('code', { text: 'driftkey ui' }),
      ' printed in your terminal. Open that link again.']);
    $('auth-screen').hidden = false;
  }

  function showBanner(text) {
    var b = $('banner');
    b.textContent = text;
    b.hidden = !text;
  }

  function relTime(iso) {
    var t = Date.parse(iso);
    if (isNaN(t)) return '';
    var s = Math.max(0, Math.round((Date.now() - t) / 1000));
    if (s < 45) return 'just now';
    var m = Math.round(s / 60);
    if (m < 60) return m + ' min ago';
    var h = Math.round(m / 60);
    if (h < 24) return h + (h === 1 ? ' hour ago' : ' hours ago');
    var d = Math.round(h / 24);
    return d + (d === 1 ? ' day ago' : ' days ago');
  }

  function fmtDuration(ms) {
    if (typeof ms !== 'number') return '?';
    return ms < 1000 ? Math.round(ms) + ' ms' : (ms / 1000).toFixed(1) + ' s';
  }

  function fmtTime(iso) {
    var d = new Date(iso);
    return isNaN(d.getTime()) ? String(iso || '') : d.toLocaleString();
  }

  // ---------- state ----------

  var state = {
    info: null,
    hosts: [],
    scans: [],
    selectedId: null,
    main: { kind: 'empty' },   // empty | loading | pending | error | scan
    running: {},               // target -> count of in-flight scans
    seq: 0                     // latest "what should the main panel show" request
  };

  // table preferences survive between scans
  var prefs = { sortKey: 'pid', sortDir: 1, query: '', hideKernel: true, mode: 'table', collapsed: {} };

  var timeEls = [];

  // ---------- sidebar ----------

  function isRunning(target) { return (state.running[target] || 0) > 0; }

  function renderInfo() {
    $('version').textContent = state.info && state.info.version ? 'version ' + state.info.version : '';
    var box = $('config-files');
    clear(box);
    var files = (state.info && state.info.ssh_configs) || [];
    if (files.length) {
      box.appendChild(el('details', { class: 'details' },
        el('summary', { text: 'Config files searched' }),
        el('ul', null, files.map(function (f) { return el('li', null, el('code', { text: f })); }))));
    }
  }

  function renderHosts() {
    var box = $('hosts');
    clear(box);
    if (!state.hosts.length) {
      box.appendChild(el('p', { class: 'empty-note', text: 'No hosts found. Add a Host entry to ~/.ssh/config, or start the UI with --ssh-config.' }));
      return;
    }
    box.appendChild(el('ul', { class: 'host-list' }, state.hosts.map(function (h) {
      var busy = isRunning(h.alias);
      return el('li', { class: 'host-row' },
        el('div', { class: 'host-info' },
          el('div', { class: 'host-alias', title: h.alias, text: h.alias }),
          el('div', { class: 'host-source', title: h.source || '', text: h.source || '' })),
        el('button', {
          class: 'btn btn-small', type: 'button', disabled: busy,
          'aria-label': 'Scan ' + h.alias, text: busy ? 'Scanning…' : 'Scan',
          onclick: function () { startScan(h.alias); }
        }));
    })));
  }

  function renderScans() {
    var box = $('scans');
    clear(box);
    timeEls = [];
    if (!state.scans.length) {
      box.appendChild(el('p', { class: 'empty-note', text: 'No scans yet. Scan a host and it will show up here.' }));
      return;
    }
    box.appendChild(el('ul', { class: 'scan-list' }, state.scans.map(function (s) {
      var ok = s.status === 'ok';
      var timeEl = el('span', { text: relTime(s.started_at) });
      timeEls.push({ node: timeEl, iso: s.started_at });
      var sel = state.selectedId === s.id;
      return el('li', { class: 'scan-item' },
        el('button', {
          class: 'row-btn' + (sel ? ' selected' : ''), type: 'button',
          title: ok ? '' : (s.error || ''),
          'aria-current': sel ? 'true' : null,
          onclick: function () { loadScan(s.id); }
        },
          el('div', { class: 'scan-top' },
            el('span', { class: 'dot ' + (ok ? 'dot-ok' : 'dot-error'), role: 'img', 'aria-label': ok ? 'Succeeded' : 'Failed' }),
            el('span', { class: 'scan-target', text: s.target })),
          el('div', { class: 'scan-bottom' }, timeEl,
            ok ? el('span', { text: s.process_count + ' processes' }) : el('span', { class: 'failed-label', text: 'failed' }))));
    })));
  }

  function refreshTimes() {
    timeEls.forEach(function (t) { t.node.textContent = relTime(t.iso); });
  }

  function refreshScans() {
    return api('/api/scans').then(function (d) {
      state.scans = (d && d.scans) || [];
      renderScans();
    }).catch(handleError);
  }

  // ---------- scanning ----------

  function startScan(target) {
    target = String(target || '').trim();
    if (!target) { $('target-input').focus(); return; }
    if (isRunning(target)) return;
    state.running[target] = 1;
    var mySeq = ++state.seq;
    state.selectedId = null;
    state.main = { kind: 'pending', target: target };
    renderHosts();
    renderScans();
    renderMain();

    api('/api/scans', { method: 'POST', body: { target: target } }).then(function (scan) {
      done();
      if (mySeq === state.seq) showScan(scan);
    }, function (err) {
      if (err.status === 401) { showAuthScreen(); return; }
      done();
      if (mySeq === state.seq) {
        state.selectedId = null;
        state.main = { kind: 'error', target: target, error: err.message };
        renderMain();
      }
    });

    function done() {
      state.running[target] = 0;
      renderHosts();
      refreshScans();
    }
  }

  function showScan(scan) {
    state.selectedId = scan.id;
    if (scan.status === 'ok' && scan.result) state.main = { kind: 'scan', scan: scan };
    else state.main = { kind: 'error', target: scan.target, error: scan.error || 'The scan failed.', id: scan.id };
    renderScans();
    renderMain();
  }

  function loadScan(id) {
    var mySeq = ++state.seq;
    state.selectedId = id;
    state.main = { kind: 'loading' };
    renderScans();
    renderMain();
    api('/api/scans/' + encodeURIComponent(id)).then(function (scan) {
      if (mySeq === state.seq) showScan(scan);
    }).catch(function (err) {
      if (mySeq !== state.seq) return;
      if (err.status === 401) { showAuthScreen(); return; }
      state.main = { kind: 'error', target: 'scan #' + id, error: err.message };
      renderMain();
    });
  }

  // ---------- main panel ----------

  function renderMain() {
    var m = $('main');
    clear(m);
    var s = state.main;
    if (s.kind === 'empty') m.appendChild(renderWelcome());
    else if (s.kind === 'loading') m.appendChild(renderBusy('Loading scan…'));
    else if (s.kind === 'pending') m.appendChild(renderBusy('Connecting to ' + s.target + ' over SSH…', 'This usually takes a few seconds, but can take up to 30. You can start other scans meanwhile.'));
    else if (s.kind === 'error') m.appendChild(renderError(s));
    else if (s.kind === 'scan') m.appendChild(renderScan(s.scan));
  }

  function renderWelcome() {
    return el('div', { class: 'card welcome' },
      el('h1', { text: 'Welcome to Driftkey' }),
      el('p', { text: 'Check a Linux host for anything unexpected, without installing anything on it.' }),
      el('ol', { class: 'steps' },
        el('li', null, el('div', null, el('strong', { text: 'Pick a host' }), ' on the left (or type one).')),
        el('li', null, el('div', null, el('strong', { text: 'Driftkey connects' }), ' over SSH with your existing keys and runs read-only commands, with nothing installed on the host.')),
        el('li', null, el('div', null, el('strong', { text: 'Review what’s running.' })))),
      el('p', { class: 'muted small', text: 'Coming soon: attacker-behaviour checks, baselines and plain-English explanations.' }));
  }

  function renderBusy(title, sub) {
    return el('div', { class: 'card center-card', role: 'status' },
      el('div', { class: 'spinner' }),
      el('h2', { text: title }),
      sub ? el('p', { class: 'hint', text: sub }) : null);
  }

  function hintFor(err, target) {
    var e = String(err || '').toLowerCase();
    if (e.indexOf('unable to authenticate') >= 0)
      return 'Your SSH key was refused. Check that `ssh ' + target + '` works in a terminal and that the right IdentityFile is set.';
    if (e.indexOf('host key mismatch') >= 0 || e.indexOf('changed') >= 0)
      return 'The host’s SSH key is different from the one Driftkey pinned. This can mean the machine was rebuilt, or that something is intercepting the connection. Verify it before trusting it.';
    if (e.indexOf('connect') >= 0 || e.indexOf('connection refused') >= 0 || e.indexOf('timeout') >= 0 || e.indexOf('deadline') >= 0)
      return 'Driftkey couldn’t reach the host. Check that it’s running and the address and port are right.';
    if (e.indexOf('no such host') >= 0)
      return 'The name didn’t resolve. Check the alias or hostname.';
    return 'Try `ssh ' + target + '` in a terminal to see whether plain SSH works.';
  }

  function renderError(s) {
    var canRetry = s.target && s.target.indexOf('scan #') !== 0;
    return el('div', { class: 'card error-card', role: 'alert' },
      el('h1', { text: 'Scan of ' + s.target + ' failed' }),
      el('pre', { class: 'error-text', text: s.error }),
      el('h3', { text: 'What to check' }),
      el('ul', null, el('li', { text: hintFor(s.error, s.target) })),
      canRetry ? el('button', {
        class: 'btn btn-primary', type: 'button', disabled: isRunning(s.target), text: 'Retry',
        onclick: function () { startScan(s.target); }
      }) : null);
  }

  // ---------- scan result view ----------

  function isKernelThread(p) {
    var a = String(p.args || '');
    return (a.charAt(0) === '[' && a.charAt(a.length - 1) === ']') || p.pid === 2 || p.ppid === 2;
  }

  function exportJSON(scan) {
    var blob = new Blob([JSON.stringify(scan, null, 2)], { type: 'application/json' });
    var url = URL.createObjectURL(blob);
    var safe = String(scan.target).replace(/[^\w.@:-]/g, '_');
    var a = el('a', { });
    a.href = url;
    a.download = 'driftkey-' + safe + '-' + scan.id + '.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function renderScan(scan) {
    var r = scan.result;
    var items = (r.processes || []).map(function (p) {
      var q = {
        pid: Number(p.pid) || 0, ppid: Number(p.ppid) || 0,
        user: String(p.user || ''), args: String(p.args || '')
      };
      return {
        p: q, kernel: isKernelThread(q), root: q.user === 'root' && !isKernelThread(q),
        h: (q.pid + ' ' + q.ppid + ' ' + q.user + ' ' + q.args).toLowerCase()
      };
    });
    var users = {};
    var rootCount = 0, kCount = 0;
    items.forEach(function (i) {
      users[i.p.user] = true;
      if (i.root) rootCount++;
      if (i.kernel) kCount++;
    });

    var tbody = el('tbody');
    var countEl = el('div', { class: 'count' });
    var headRow = el('tr');
    var segTable = el('button', { type: 'button', text: 'Table', onclick: function () { setMode('table'); } });
    var segTree = el('button', { type: 'button', text: 'Tree', onclick: function () { setMode('tree'); } });
    var treeBtns = el('span', { class: 'seg' },
      el('button', { type: 'button', text: 'Expand all', onclick: function () { prefs.collapsed = {}; update(); } }),
      el('button', { type: 'button', text: 'Collapse all', onclick: function () {
        items.forEach(function (i) { prefs.collapsed[i.p.pid] = true; });
        update();
      } }));

    function setMode(m) { prefs.mode = m; update(); }

    function matches(i) {
      if (prefs.hideKernel && i.kernel) return false;
      var q = prefs.query.trim().toLowerCase();
      return !q || i.h.indexOf(q) >= 0;
    }

    function cell(cls, text) { return el('td', { class: cls, text: text }); }

    function rowFor(i, depth, tree, row) {
      var p = i.p;
      var pidCell;
      if (tree) {
        var lead;
        if (row.hasKids) {
          var open = !prefs.collapsed[p.pid] || prefs.query.trim() !== '';
          lead = el('button', {
            class: 'toggle', type: 'button', text: open ? '▾' : '▸',
            'aria-label': (open ? 'Collapse ' : 'Expand ') + 'PID ' + p.pid,
            onclick: function () {
              if (prefs.collapsed[p.pid]) delete prefs.collapsed[p.pid]; else prefs.collapsed[p.pid] = true;
              update();
            }
          });
        } else lead = el('span', { class: 'toggle-spacer' });
        pidCell = el('td', { class: 'num' }, el('div', { class: 'pid-cell' }, lead, String(p.pid)));
        pidCell.firstChild.style.paddingLeft = (depth * 16) + 'px';
      } else pidCell = cell('num', String(p.pid));

      var userCell = el('td', { class: 'user', title: p.user }, p.user, i.root ? el('span', { class: 'tag', text: 'root' }) : null);
      var cmd = p.args
        ? el('span', { class: 'cmd-text', text: p.args })
        : el('span', { class: 'cmd-text no-cmd', text: '(no command line)' });
      var tr = el('tr', { class: (i.kernel ? 'kthread ' : '') + (row && !row.match ? 'context' : '') },
        pidCell, cell('num', String(p.ppid)), userCell,
        el('td', { class: 'cmd', title: p.args }, cmd));
      return tr;
    }

    function cmpFor(key, dir) {
      return function (a, b) {
        var x = a.p[key], y = b.p[key], c;
        if (key === 'pid' || key === 'ppid') c = x - y;
        else c = String(x).localeCompare(String(y));
        if (c === 0) c = a.p.pid - b.p.pid;
        return c * dir;
      };
    }

    function buildTree() {
      var byPid = {}, kids = {};
      items.forEach(function (i) { byPid[i.p.pid] = i; });
      items.forEach(function (i) {
        var parentKnown = byPid[i.p.ppid] !== undefined && i.p.ppid !== i.p.pid;
        var key = parentKnown ? i.p.ppid : 'root';
        (kids[key] = kids[key] || []).push(i);
      });
      var byPidSort = function (a, b) { return a.p.pid - b.p.pid; };
      var seen = new Set();
      var rows = [];
      var q = prefs.query.trim() !== '';
      var matchCount = 0;
      function walk(i, depth) {
        if (seen.has(i)) return false;
        seen.add(i);
        var list = (kids[i.p.pid] || []).filter(function (c) { return c !== i; }).sort(byPidSort);
        var row = { item: i, depth: depth, hasKids: list.length > 0, match: matches(i) };
        var mark = rows.length;
        rows.push(row);
        var any = row.match;
        if (row.match) matchCount++;
        if (!prefs.collapsed[i.p.pid] || q) {
          list.forEach(function (c) { if (walk(c, depth + 1)) any = true; });
        }
        if (!any) { rows.length = mark; return false; }
        return true;
      }
      (kids.root || []).sort(byPidSort).forEach(function (i) { walk(i, 0); });
      return { rows: rows, matchCount: matchCount };
    }

    function update() {
      var tree = prefs.mode === 'tree';
      segTable.className = tree ? '' : 'active';
      segTree.className = tree ? 'active' : '';
      treeBtns.hidden = !tree;

      clear(headRow);
      [['pid', 'PID'], ['ppid', 'PPID'], ['user', 'User'], ['args', 'Command']].forEach(function (c) {
        var th = el('th', { scope: 'col' });
        if (tree) th.appendChild(el('span', { class: 'th-static', text: c[1] }));
        else {
          var sorted = prefs.sortKey === c[0];
          th.setAttribute('aria-sort', sorted ? (prefs.sortDir > 0 ? 'ascending' : 'descending') : 'none');
          th.appendChild(el('button', {
            class: 'th-btn' + (sorted ? ' sorted' : ''), type: 'button',
            text: c[1] + (sorted ? (prefs.sortDir > 0 ? ' ▲' : ' ▼') : ''),
            title: 'Sort by ' + c[1],
            onclick: function () {
              if (prefs.sortKey === c[0]) prefs.sortDir = -prefs.sortDir;
              else { prefs.sortKey = c[0]; prefs.sortDir = 1; }
              update();
            }
          }));
        }
        headRow.appendChild(th);
      });

      var frag = document.createDocumentFragment();
      var shown;
      if (tree) {
        var t = buildTree();
        shown = t.matchCount;
        t.rows.forEach(function (row) { frag.appendChild(rowFor(row.item, row.depth, true, row)); });
        if (!t.rows.length) frag.appendChild(emptyRow());
      } else {
        var list = items.filter(matches).sort(cmpFor(prefs.sortKey, prefs.sortDir));
        shown = list.length;
        list.forEach(function (i) { frag.appendChild(rowFor(i, 0, false, null)); });
        if (!list.length) frag.appendChild(emptyRow());
      }
      clear(tbody);
      tbody.appendChild(frag);
      countEl.textContent = 'Showing ' + shown + ' of ' + items.length + ' processes';
    }

    function emptyRow() {
      return el('tr', null, el('td', { class: 'empty-row', colspan: '4',
        text: items.length ? 'No processes match your filters. Try clearing the search or showing kernel threads.' : 'No processes were reported by this host.' }));
    }

    var search = el('input', {
      class: 'input', type: 'text', placeholder: 'Search PID, user or command', 'aria-label': 'Search processes',
      value: prefs.query, spellcheck: 'false', autocomplete: 'off',
      oninput: function (e) { prefs.query = e.target.value; update(); }
    });
    var hideCb = el('input', {
      type: 'checkbox', checked: prefs.hideKernel,
      onchange: function (e) { prefs.hideKernel = e.target.checked; update(); }
    });

    var subtitle = [(r.user || '?') + '@' + (r.addr || '?'), r.kernel || 'unknown OS',
      'scanned ' + fmtTime(r.started_at || scan.started_at), 'took ' + fmtDuration(r.duration_ms)].join(' · ');

    var view = el('div', { class: 'scan' },
      el('div', { class: 'scan-head' },
        el('div', null,
          el('h1', { text: r.hostname || scan.target }),
          el('div', { class: 'subtitle', text: subtitle })),
        el('div', { class: 'actions' },
          el('button', {
            class: 'btn', type: 'button', disabled: isRunning(scan.target), text: 'Rescan',
            onclick: function () { startScan(scan.target); }
          }),
          el('button', { class: 'btn', type: 'button', text: 'Export JSON', onclick: function () { exportJSON(scan); } }))),
      r.new_host_key ? el('div', { class: 'info-banner', role: 'status',
        text: 'First connection to this host: Driftkey pinned its SSH key (' + r.new_host_key + '). Future scans will refuse to connect if this key changes.' }) : null,
      el('div', { class: 'tiles' },
        tile(items.length, 'Processes'),
        tile(Object.keys(users).length, 'Users'),
        tile(rootCount, 'Root processes'),
        tile(kCount, 'Kernel threads')),
      el('div', { class: 'card proc-card' },
        el('div', { class: 'toolbar' },
          search,
          el('label', { class: 'check' }, hideCb, 'Hide kernel threads'),
          el('span', { class: 'seg', role: 'group', 'aria-label': 'View' }, segTable, segTree),
          treeBtns,
          countEl),
        el('div', { class: 'table-wrap' },
          el('table', null,
            el('colgroup', null, el('col', { class: 'c-pid' }), el('col', { class: 'c-ppid' }), el('col', { class: 'c-user' }), el('col')),
            el('thead', null, headRow), tbody))));

    update();
    return view;
  }

  function tile(value, label) {
    return el('div', { class: 'tile' },
      el('div', { class: 'tile-value', text: String(value) }),
      el('div', { class: 'tile-label', text: label }));
  }

  // ---------- startup ----------

  function handleError(err) {
    if (err && err.status === 401) { showAuthScreen(); return; }
    showBanner(err && err.message ? err.message : 'Something went wrong.');
  }

  function init() {
    initToken();
    if (!token) { showAuthScreen(); return; }

    $('scan-form').addEventListener('submit', function (e) {
      e.preventDefault();
      var input = $('target-input');
      var v = input.value.trim();
      if (!v) { input.focus(); return; }
      startScan(v);
    });

    renderHosts();
    renderScans();
    renderMain();
    setInterval(refreshTimes, 30000);

    Promise.all([
      api('/api/info').catch(function (e) { return { __err: e }; }),
      api('/api/hosts').catch(function (e) { return { __err: e }; }),
      api('/api/scans').catch(function (e) { return { __err: e }; })
    ]).then(function (res) {
      var errs = res.filter(function (r) { return r && r.__err; }).map(function (r) { return r.__err; });
      if (errs.some(function (e) { return e.status === 401; })) { showAuthScreen(); return; }
      if (errs.length) showBanner(errs[0].message);
      if (!res[0].__err) state.info = res[0];
      if (!res[1].__err) state.hosts = res[1].hosts || [];
      if (!res[2].__err) state.scans = res[2].scans || [];
      renderInfo();
      renderHosts();
      renderScans();
      if (state.scans.length && state.main.kind === 'empty') loadScan(state.scans[0].id);
    });
  }

  init();
})();
