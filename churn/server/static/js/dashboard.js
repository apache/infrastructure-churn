/* Churn dashboard. Plain JavaScript, no framework, no build step.

   The page is five views (Fleet, Machine, Findings, Clients, Pending approvals)
   over one small set of JSON endpoints. It asks the server for fresh data every
   five seconds for whatever is on screen, and less often for the slower ranges.
   Nothing is loaded from, or sent to, any other host. */
(function () {
  'use strict';

  const { TimeChart, BarChart, Heatmap, fmt, el } = Charts;
  const $ = (id) => document.getElementById(id);

  const RANGE_LABEL = { '15m': 'the last 15 minutes', '1h': 'the last hour', '6h': 'the last 6 hours',
                        '24h': 'the last 24 hours', '7d': 'the last 7 days', '30d': 'the last 30 days' };
  const SERIES_EVERY = { '15m': 5, '1h': 5, '6h': 30, '24h': 30, '7d': 120, '30d': 120 };   // seconds
  const TABLES_EVERY = { '15m': 20, '1h': 30, '6h': 60, '24h': 60, '7d': 180, '30d': 180 };
  // The five kinds of client, always in these colours: in the charts, in the small
  // bars of the origin lists and in the share bar. "dark" marks the colours that
  // need dark lettering on top of them.
  const KINDS = [
    { key: 'browser', label: 'Browsers', color: 'series-1' },
    { key: 'bot', label: 'Bots and crawlers', color: 'series-3' },
    { key: 'tool', label: 'Tools and scripts', color: 'series-4', dark: true },
    { key: 'fake', label: 'Faked user agents', color: 'series-8' },
    { key: 'other', label: 'Other', color: 'muted', dark: true },
  ];
  // As a CSS variable, so that the colour follows the light and dark theme by itself.
  const kindColor = (kind) => `var(--${kind.color})`;

  // The origin lists: which there are, which card each lives in on the two views
  // that show them, and which way round each order starts. The first three orders
  // start with the largest. Client types start with the lowest score, because the
  // origins worth a look are the ones full of faked agents and bots.
  const ORIGIN_TABLES = ['asns', 'prefixes', 'ips'];
  const ORIGIN_CARDS = {
    fleet: { asns: 'fleetAsns', prefixes: 'fleetPrefixes', ips: 'fleetIps' },
    machine: { asns: 'asns', prefixes: 'prefixes', ips: 'ips' },
    focus: { asns: 'focusAsns', prefixes: 'focusPrefixes', ips: 'focusIps' },
  };
  // The filter on one origin or user agent ("focus"): what each kind is called, and
  // which of the origin lists have something to say about it. A network has prefixes
  // and addresses, a prefix or a block has addresses, an address has none of them,
  // and a user agent has all three: they say who sends it.
  const FOCUS_KIND = { asn: 'Network', prefix: 'Prefix', block: 'Block', ip: 'Address', agent: 'User agent', ua: 'User agent string' };
  const FOCUS_LISTS = { asn: ['prefixes', 'ips'], prefix: ['ips'], block: ['ips'], ip: [],
                        agent: ['asns', 'prefixes', 'ips'], ua: ['asns', 'prefixes', 'ips'] };
  const isAgentFocus = (f) => !!f && (f.kind === 'agent' || f.kind === 'ua');
  const LARGEST_FIRST = { reqs: true, bytes: true, errors: true, types: false };
  const TYPES_SORT_TITLE = 'Sort by client types. Every origin gets a score: +1 for each browser request, ' +
    '0 for a tool, −0.5 for a bot, −1 for a faked user agent, divided by its number of requests.';
  const originState = () => ({
    level: 'ips',        // the address list: 'ips' one by one, 'blocks' grouped by /24 and /56
    sort: Object.fromEntries(ORIGIN_TABLES.map((t) => [t, { by: 'reqs', desc: true }])),
    data: {},            // the last answer for each list
    ticket: {},          // to tell a late answer from the one that is wanted now
  });
  const SEVERITY_RANK = { critical: 0, warning: 1, notice: 2 };
  const bySeverity = (a, b) => (b.active - a.active) || (SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]) || (b.last_seen - a.last_seen);
  const KIND_LABEL = { browser: 'browser', bot: 'bot', tool: 'tool', fake: 'faked', other: 'other' };

  const state = {
    view: 'fleet', client: 'all', site: '', range: '1h',
    focus: null,         // { kind, key } while the page is narrowed to one origin or user agent
    overview: null, findingsState: 'active',
    loaded: {},          // what was last fetched and when, to decide what is due
    tables: null,
    origins: { fleet: originState(), machine: originState(), focus: originState() },
    shareBy: 'reqs',     // the share bar of client types: by 'reqs' or by 'bytes'
  };
  const C = {};          // charts, by name
  const cards = {};      // their cards, by name

  // ------------------------------------------------------------ helpers --
  function h(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === 'class') node.className = v;
      else if (k === 'text') node.textContent = v;
      else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v === true ? '' : v);
    }
    for (const c of children.flat()) {
      if (c == null || c === false) continue;
      node.append(c.nodeType ? c : document.createTextNode(String(c)));
    }
    return node;
  }
  function ago(ts) {
    if (!ts) return 'never';
    const s = Math.max(0, Date.now() / 1000 - ts);
    if (s < 10) return 'just now';
    if (s < 90) return Math.round(s) + ' s ago';
    if (s < 5400) return Math.round(s / 60) + ' min ago';
    if (s < 129600) return Math.round(s / 3600) + ' h ago';
    return Math.round(s / 86400) + ' days ago';
  }
  function when(ts) {
    if (!ts) return '–';
    const d = new Date(ts * 1000);
    return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) + ' ' +
           d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
  }
  const pct = (part, whole) => (whole > 0 ? (100 * part) / whole : 0);
  const last = (arr) => { for (let i = (arr || []).length - 1; i >= 0; i--) if (arr[i] != null) return arr[i]; return null; };

  // ---- the filter on one origin or user agent
  const focusText = () => (state.focus ? `${state.focus.kind}:${state.focus.key}` : '');
  // The filter applies to the two views that show traffic; the others ignore it.
  const focusOn = () => !!state.focus && (state.view === 'fleet' || (state.view === 'machine' && state.client !== 'all'));
  const focusWho = () => (state.view === 'fleet' ? 'client=all' : `client=${state.client}&site=${encodeURIComponent(state.site)}`);
  function focusLabel(f) {
    if (f.kind === 'asn') return +f.key > 0 ? 'AS' + f.key : +f.key < 0 ? 'private and local addresses' : 'unrouted addresses';
    return f.key === '' ? '(empty)' : String(f.key);
  }
  function glass() {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 16 16');
    svg.setAttribute('aria-hidden', 'true');
    const ring = document.createElementNS(ns, 'circle');
    for (const [k, v] of [['cx', 6.5], ['cy', 6.5], ['r', 4.5]]) ring.setAttribute(k, v);
    const handle = document.createElementNS(ns, 'path');
    handle.setAttribute('d', 'M10 10l4.5 4.5');
    svg.append(ring, handle);
    return svg;
  }
  /* The looking glass: narrows the page to this one origin or user agent. "more"
     carries anything else that has to change with it, such as the machine. */
  function zoomButton(kind, key, more) {
    const focus = { kind, key: key == null ? '' : String(key) };
    const what = `${FOCUS_KIND[kind].toLowerCase()} ${focusLabel(focus)}`;
    return h('button', { type: 'button', class: 'zoom', title: `Show only ${what}`, 'aria-label': `Show only ${what}`,
      onclick: (e) => { e.stopPropagation(); go(Object.assign({ focus }, more || {})); window.scrollTo(0, 0); } }, glass());
  }

  function showError(message) {
    const banner = $('error-banner');
    banner.textContent = message || '';
    banner.hidden = !message;
  }

  async function api(path, options) {
    const opts = Object.assign({ credentials: 'same-origin' }, options || {});
    opts.headers = Object.assign({ 'X-No-Redirect': '1' }, opts.headers || {});
    const response = await fetch(path, opts);
    if (response.status === 401 || response.status === 403) {
      const text = await response.text();
      if (/logged in/i.test(text)) {
        // The session has run out. Reloading the page sends the browser through the login.
        const stamp = +(sessionStorage.getItem('churn-relogin') || 0);
        if (Date.now() - stamp > 60000) {
          sessionStorage.setItem('churn-relogin', String(Date.now()));
          location.reload();
        }
        throw new Error('Your session has expired. Reload the page to sign in again.');
      }
      throw new Error(text.trim() || 'Access denied. Churn needs an account with root access.');
    }
    if (!response.ok) {
      let detail = '';
      try { detail = (await response.json()).error || ''; } catch (e) { /* not JSON */ }
      throw new Error(detail || `The server answered ${response.status} for ${path}`);
    }
    return response.json();
  }
  function adminCall(method, path, body) {
    return api(path, {
      method,
      headers: { 'X-Churn-Admin': '1', 'Content-Type': 'application/json' },
      body: body ? JSON.stringify(body) : undefined,
    });
  }

  // ---------------------------------------------------- cards and tables --
  function makeCard(parent, name, title, sub, options) {
    const o = options || {};
    const subEl = h('span', { class: 'card-sub', text: sub || '' });
    const head = h('header', { class: 'card-head' }, h('h3', { text: title }), subEl);
    const body = h('div', { class: 'chart' });
    const tableView = h('div', { class: 'table-view', hidden: true });
    const root = h('article', { class: 'card' + (o.span2 ? ' span2' : '') + (o.wide ? ' wide' : '') }, head, body, tableView);
    if (o.extra) head.append(o.extra);
    if (o.table !== false) {
      const button = h('button', { class: 'tbl', type: 'button', 'aria-pressed': 'false', text: 'Table' });
      button.addEventListener('click', () => {
        const on = button.getAttribute('aria-pressed') !== 'true';
        button.setAttribute('aria-pressed', String(on));
        root.classList.toggle('show-table', on);
        tableView.hidden = !on;
        if (on) fillChartTable(name);
      });
      head.append(button);
    }
    parent.append(root);
    cards[name] = { root, body, sub: subEl, tableView };
    return cards[name];
  }
  function fillChartTable(name) {
    const card = cards[name];
    const chart = C[name];
    if (!card || !chart || card.tableView.hidden || !chart.tableData) return;
    const data = chart.tableData();
    const table = h('table', {},
      h('thead', {}, h('tr', {}, data.columns.map((c, i) => h('th', { class: i ? 'num' : '', text: c })))),
      h('tbody', {}, data.rows.map((r) => h('tr', {}, r.map((v, i) => h('td', { class: i ? 'num' : '', text: v }))))));
    card.tableView.replaceChildren(table);
  }
  function timeChart(parent, name, title, sub, opts, cardOpts) {
    const card = makeCard(parent, name, title, sub, cardOpts);
    C[name] = new TimeChart(card.body, opts);
    return C[name];
  }
  function barChart(parent, name, title, sub, opts, cardOpts) {
    const card = makeCard(parent, name, title, sub, cardOpts);
    C[name] = new BarChart(card.body, opts || {});
    return C[name];
  }
  function setTime(name, t, data, x0, x1) {
    if (!C[name]) return;
    C[name].setData(t, data, x0, x1);
    fillChartTable(name);
  }

  /* columns: [{ label, num, cls, cell(row) -> node or text, sort, sortTitle }]
     A column with "sort" gets a heading that can be clicked, when the options carry
     onSort(key). options.sort = { by, desc } says which order the rows are in now. */
  function headCell(column, o) {
    const th = h('th', { class: column.num ? 'num' : '' });
    if (!column.sort || !o.onSort) {
      th.textContent = column.label;
      return th;
    }
    const active = !!o.sort && o.sort.by === column.sort;
    if (active) th.setAttribute('aria-sort', o.sort.desc ? 'descending' : 'ascending');
    th.append(h('button', {
      type: 'button', class: 'sort', 'data-sort': column.sort,
      title: (column.sortTitle || `Sort by ${column.label.toLowerCase()}.`) + (active ? ' Click to turn the order around.' : ''),
      onclick: () => o.onSort(column.sort),
    }, column.label, h('span', { class: 'arrow', 'aria-hidden': 'true', text: active ? (o.sort.desc ? '▼' : '▲') : '↕' })));
    return th;
  }
  function renderTable(container, columns, rows, options) {
    const o = options || {};
    const head = h('thead', {}, h('tr', {}, columns.map((c) => headCell(c, o))));
    const body = h('tbody');
    if (!rows || !rows.length) {
      body.append(h('tr', { class: 'empty-row' }, h('td', { colspan: columns.length, text: o.empty || 'Nothing to show yet' })));
    }
    for (const row of rows || []) {
      const tr = h('tr', { class: o.onRow ? 'click' : '' });
      for (const c of columns) {
        const value = c.cell(row);
        const td = h('td', { class: (c.num ? 'num ' : '') + (c.cls || '') });
        if (Array.isArray(value)) td.append(...value.filter((v) => v != null));
        else if (value != null) td.append(value.nodeType ? value : document.createTextNode(String(value)));
        tr.append(td);
      }
      if (o.onRow) tr.addEventListener('click', (e) => { if (!e.target.closest('button, a')) o.onRow(row); });
      body.append(tr);
    }
    // The table is built anew every time. If the keyboard was on one of its sort
    // headings, put it back on the same heading of the new table.
    const focused = document.activeElement;
    const refocus = focused && container.contains(focused) ? focused.getAttribute('data-sort') : null;
    container.replaceChildren(h('table', { class: 'data ' + (o.cls || '') }, head, body));
    if (refocus) {
      const again = container.querySelector(`button.sort[data-sort="${refocus}"]`);
      if (again) again.focus();
    }
  }
  function keyCell(main, sub, share, tag, zoom) {
    const bar = h('span', { class: 'share' });
    bar.style.width = Math.max(1, Math.min(100, share || 0)) + '%';
    return [h('span', { class: 'k', title: main }, zoom || null, main, tag ? [' ', h('span', { class: 'pill notice', text: tag })] : null),
            sub ? h('span', { class: 'sub', title: sub, text: sub }) : null, bar];
  }
  function mixBar(row) {
    const total = KINDS.reduce((sum, k) => sum + (row[k.key] || 0), 0) || 1;
    const bar = h('span', { class: 'mix' });
    const parts = [];
    for (const k of KINDS) {
      const n = row[k.key] || 0;
      if (!n) continue;
      const seg = h('span');
      seg.style.width = (100 * n) / total + '%';
      seg.style.background = kindColor(k);
      bar.append(seg);
      parts.push(`${k.label}: ${fmt.compact(n)}`);
    }
    if (row.score != null) parts.push(`score ${row.score > 0 ? '+' : ''}${row.score.toFixed(2)}`.replace('-', '−'));
    bar.title = parts.join(', ');
    return bar;
  }
  /* The row of coloured squares that says what the colours of those bars mean. */
  function kindLegend(target) {
    target.replaceChildren(h('span', { class: 'legend-title', text: 'Client types:' }), ...KINDS.map((k) => {
      const square = h('span', { class: 'key-rect' });
      square.style.background = kindColor(k);
      return h('span', { class: 'legend-item' }, square, k.label);
    }));
  }
  function tableCard(parent, name, title, sub, extra, wide) {
    const subEl = h('span', { class: 'card-sub', text: sub || '' });
    const head = h('header', { class: 'card-head' }, h('h3', { text: title }), subEl, extra || null);
    const wrap = h('div', { class: 'table-wrap' });
    const root = h('article', { class: 'card' + (wide ? ' wide' : '') }, head, wrap);
    parent.append(root);
    cards[name] = { root, wrap, sub: subEl, title: head.firstChild };
    return wrap;
  }
  function seg(options, current, onPick) {
    const root = h('div', { class: 'seg small' });
    for (const [value, label] of options) {
      const b = h('button', { type: 'button', text: label, 'aria-pressed': String(value === current) });
      b.addEventListener('click', () => {
        for (const other of root.children) other.setAttribute('aria-pressed', 'false');
        b.setAttribute('aria-pressed', 'true');
        onPick(value);
      });
      root.append(b);
    }
    return root;
  }

  function tile(parent, key, label, hero) {
    const value = h('div', { class: 'tile-value' + (hero ? '' : ' sm'), text: '–' });
    const sub = h('div', { class: 'tile-sub' });
    const meterFill = h('span');
    const meter = h('div', { class: 'meter', hidden: true }, meterFill);
    parent.append(h('div', { class: 'tile' }, h('div', { class: 'tile-label', text: label }), value, meter, sub));
    return { value, sub, meter, meterFill };
  }
  function setTile(t, value, sub, meterPct) {
    t.value.textContent = value;
    t.sub.textContent = sub || '';
    t.meter.hidden = meterPct == null;
    if (meterPct != null) {
      t.meterFill.style.width = Math.max(0, Math.min(100, meterPct)) + '%';
      t.meterFill.className = meterPct >= 90 ? 'crit' : meterPct >= 75 ? 'warn' : '';
    }
  }

  function sparkline(points) {
    const canvas = h('canvas', { class: 'spark', width: 240, height: 52 });
    const ctx = canvas.getContext('2d');
    const values = points.map((p) => p[1]);
    const max = Math.max(1e-9, ...values);
    if (values.length > 1) {
      ctx.beginPath();
      values.forEach((v, i) => {
        const x = 2 + (i / (values.length - 1)) * 236;
        const y = 48 - (v / max) * 44;
        if (i) ctx.lineTo(x, y); else ctx.moveTo(x, y);
      });
      ctx.lineWidth = 3;
      ctx.strokeStyle = Charts.color('series-1');
      ctx.stroke();
    }
    canvas.title = values.length ? `Requests per second over the last ${Math.round((points.length * 5) / 60)} minutes, peak ${fmt.rps(max)}` : '';
    return canvas;
  }

  // -------------------------------------------------------------- dialog --
  function ask(title, bodyNodes, actions) {
    const dialog = $('dialog');
    $('dialog-title').textContent = title;
    $('dialog-body').replaceChildren(...bodyNodes);
    return new Promise((resolve) => {
      const buttons = actions.map((a) => {
        const b = h('button', { type: 'button', class: 'btn ' + (a.cls || ''), text: a.label });
        b.addEventListener('click', () => { dialog.close(); resolve(a.value); });
        return b;
      });
      $('dialog-actions').replaceChildren(...buttons);
      dialog.addEventListener('cancel', () => resolve(null), { once: true });
      dialog.showModal();
    });
  }

  // ------------------------------------------------------------- routing --
  function readHash() {
    const params = new URLSearchParams(location.hash.replace(/^#/, ''));
    const bare = [...params.keys()].find((k) => ['fleet', 'machine', 'findings', 'clients', 'pending'].includes(k));
    state.view = params.get('view') || bare || 'fleet';
    if (params.get('client')) state.client = params.get('client');
    state.site = params.get('site') || '';
    if (RANGE_LABEL[params.get('range')]) state.range = params.get('range');
    const focus = params.get('focus') || '';
    const colon = focus.indexOf(':');
    const kind = focus.slice(0, colon);
    const wanted = colon > 0 && FOCUS_KIND[kind] ? { kind, key: focus.slice(colon + 1) } : null;
    if (focusText() !== (wanted ? `${wanted.kind}:${wanted.key}` : '')) setFocus(wanted);
    if (state.view === 'machine' && state.client === 'all' && state.overview && state.overview.clients.length === 1) {
      state.client = state.overview.clients[0].id;
    }
  }
  function writeHash() {
    const params = new URLSearchParams({ view: state.view });
    if (state.client !== 'all') params.set('client', state.client);
    if (state.site) params.set('site', state.site);
    params.set('range', state.range);
    if (state.focus) params.set('focus', focusText());
    const next = '#' + params.toString();
    if (location.hash !== next) history.replaceState(null, '', next);
  }
  function setFocus(focus) {
    state.focus = focus;
    // What was on screen belongs to the previous filter.
    state.focusData = null;
    state.origins.focus.data = {};
  }
  function go(changes) {
    if ('focus' in changes) {
      const next = changes.focus;
      if ((next ? `${next.kind}:${next.key}` : '') !== focusText()) setFocus(next);
      changes = Object.assign({}, changes);
      delete changes.focus;
    }
    Object.assign(state, changes);
    if (state.view === 'machine' && state.client === 'all') {
      const clients = (state.overview && state.overview.clients) || [];
      if (clients.length) state.client = clients[0].id;
    }
    writeHash();
    applyState();
    refresh(true);
  }
  function applyState() {
    for (const view of document.querySelectorAll('.view')) view.hidden = view.id !== 'view-' + state.view;
    for (const a of $('tabs').querySelectorAll('a')) {
      if (a.dataset.view === state.view) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
    }
    for (const b of $('range').querySelectorAll('button')) b.setAttribute('aria-pressed', String(b.dataset.range === state.range));
    $('pick-client').value = state.client;
    $('pick-site-wrap').hidden = !(state.view === 'machine' && state.client !== 'all');
    const client = clientInfo(state.client);
    const zoomed = focusOn();
    $('context').textContent = (state.view === 'machine' && client
      ? client.name + (state.site ? ' · ' + state.site : '')
      : { fleet: 'Fleet overview', machine: 'Machine', findings: 'Findings', clients: 'Clients', pending: 'Pending approvals' }[state.view])
      + (zoomed ? ' · ' + focusLabel(state.focus) : '');
    // While a filter is set, its view stands in for the Fleet or Machine view.
    $('focus-chip').hidden = !zoomed;
    $('focus-view').hidden = !zoomed;
    if (zoomed) {
      $('view-' + state.view).hidden = true;
      $('focus-chip-kind').textContent = FOCUS_KIND[state.focus.kind];
      $('focus-chip-text').textContent = focusLabel(state.focus);
      $('focus-chip').title = `Showing only ${FOCUS_KIND[state.focus.kind].toLowerCase()} ${focusLabel(state.focus)}`;
      renderFocusHead();
    }
    document.title = 'Churn · ' + $('context').textContent;
    $('machine-empty').hidden = !(state.view === 'machine' && state.client === 'all');
    $('machine-body').hidden = state.client === 'all';
    $('machine-system').hidden = !!state.site;
  }
  function clientInfo(id) {
    return ((state.overview && state.overview.clients) || []).find((c) => c.id === id) || null;
  }

  // ------------------------------------------------------------ overview --
  let fleetTiles = null;
  async function loadOverview() {
    const data = await api('api/overview');
    state.overview = data;
    const picker = $('pick-client');
    const wanted = ['all', ...data.clients.map((c) => c.id)].join();
    if (picker.dataset.have !== wanted + data.clients.map((c) => c.name).join()) {
      picker.replaceChildren(h('option', { value: 'all', text: 'All machines' }),
        ...data.clients.map((c) => h('option', { value: c.id, text: c.name })));
      picker.dataset.have = wanted + data.clients.map((c) => c.name).join();
      if (state.client !== 'all' && !clientInfo(state.client)) state.client = 'all';
      picker.value = state.client;
    }
    const counts = { critical: 0, warning: 0, notice: 0 };
    for (const c of data.clients) for (const [k, v] of Object.entries(c.findings || {})) counts[k] = (counts[k] || 0) + v;
    const total = counts.critical + counts.warning + counts.notice;
    const fb = $('badge-findings');
    fb.hidden = !total;
    fb.textContent = total;
    fb.className = 'badge' + (counts.critical ? ' crit' : counts.warning ? ' attn' : '');
    const pb = $('badge-pending');
    pb.hidden = !data.pending;
    pb.textContent = data.pending;
    state.findingCounts = counts;
    const online = data.clients.filter((c) => c.online).length;
    $('live').className = 'live ' + (data.clients.length && online === data.clients.length ? 'ok' : online ? 'ok' : 'bad');
    $('live-text').textContent = data.clients.length
      ? `${online} of ${data.clients.length} machines reporting`
      : 'no approved clients yet';
    if (state.view === 'fleet') renderFleetOverview();
    if (state.view === 'machine') renderMachineNow();
  }

  function renderFleetOverview() {
    const data = state.overview;
    if (!fleetTiles) {
      const row = $('fleet-tiles');
      fleetTiles = {
        machines: tile(row, 'machines', 'Machines reporting', true),
        rps: tile(row, 'rps', 'Requests per second', true),
        errors: tile(row, 'errors', 'Server errors per second'),
        traffic: tile(row, 'traffic', 'Traffic sent'),
        findings: tile(row, 'findings', 'Active findings'),
        pending: tile(row, 'pending', 'Pending approvals'),
      };
    }
    const live = data.clients.filter((c) => c.online);
    const sum = (key) => live.reduce((acc, c) => acc + (c[key] || 0), 0);
    const suspended = data.clients.filter((c) => c.status === 'suspended').length;
    setTile(fleetTiles.machines, `${live.length} / ${data.clients.length}`,
      suspended ? `${suspended} suspended` : live.length === data.clients.length ? 'all reporting' : 'some are silent');
    setTile(fleetTiles.rps, fmt.rps(sum('rps')), 'across all machines, right now');
    const e5 = sum('e5');
    setTile(fleetTiles.errors, fmt.rps(e5), `${fmt.rps(sum('e4'))} client errors (4xx) per second`);
    fleetTiles.errors.value.classList.toggle('delta-bad', e5 > 0 && pct(e5, sum('rps')) > 5);
    setTile(fleetTiles.traffic, fmt.rate(sum('bps')), 'response bytes, right now');
    const fc = state.findingCounts || {};
    setTile(fleetTiles.findings, String((fc.critical || 0) + (fc.warning || 0) + (fc.notice || 0)),
      `${fc.critical || 0} critical, ${fc.warning || 0} warning, ${fc.notice || 0} notice`);
    setTile(fleetTiles.pending, String(data.pending), data.pending ? 'waiting for a decision' : 'nobody is waiting');

    renderTable($('fleet-machines'), [
      { label: 'Machine', cls: 'name', cell: (c) => [
        h('span', { class: 'dot-state ' + (c.status === 'suspended' ? 'off' : c.online ? 'ok' : 'bad') }), c.name,
        h('span', { class: 'sub', text: c.status === 'suspended' ? 'suspended' : c.online ? 'reporting' : 'silent since ' + ago(c.last_seen) })] },
      { label: 'Requests / s', num: true, cell: (c) => fmt.rps(c.rps) },
      { label: 'Last 15 minutes', cell: (c) => sparkline(c.recent || []) },
      { label: '5xx / s', num: true, cell: (c) => fmt.rps(c.e5) },
      { label: 'Unique clients', num: true, cell: (c) => (c.unique == null ? '–' : fmt.compact(c.unique)) },
      { label: 'CPU', num: true, cell: (c) => fmt.pct(c.cpu) },
      { label: 'Memory', num: true, cell: (c) => fmt.pct(c.mem) },
      { label: 'Load', num: true, cell: (c) => (c.load == null ? '–' : fmt.num(c.load)) },
      { label: 'Network in / out', num: true, cell: (c) => (c.rx == null ? '–' : `${fmt.rate(c.rx)} / ${fmt.rate(c.tx)}`) },
      { label: 'Findings', cell: (c) => findingPills(c.findings) },
      { label: 'Client', cell: (c) => clientHealth(c) },
    ], data.clients, { onRow: (c) => go({ view: 'machine', client: c.id, site: '' }),
                       empty: 'No approved clients yet. New clients show up under "Pending approvals".' });
  }
  function findingPills(counts) {
    const out = [];
    for (const level of ['critical', 'warning', 'notice']) {
      if (counts && counts[level]) out.push(h('span', { class: 'pill ' + level, text: `${counts[level]} ${level}` }), ' ');
    }
    return out.length ? out : h('span', { class: 'sub', text: 'none' });
  }
  function clientHealth(c) {
    const stats = c.client_stats || {};
    const notes = [];
    if (stats.backfilling) notes.push('backfilling');
    if (stats.behind) notes.push('catching up');
    if (stats.spooled) notes.push(`${stats.spooled} spooled`);
    if (stats.errors) notes.push(`${stats.errors} unreadable logs`);
    if (stats.bad_lines) notes.push(`${fmt.compact(stats.bad_lines)} lines not understood`);
    if (stats.oversized) notes.push(`${fmt.compact(stats.oversized)} overlong lines`);
    if (stats.dropped_origins) notes.push('origin list capped');
    if (stats.dropped_paths) notes.push('path list capped');
    if (c.rejected) notes.push(`${c.rejected} packets refused`);
    const text = `v${c.version || '?'}` + (stats.files != null ? `, ${stats.files} logs` : '');
    return [text, notes.length ? h('span', { class: 'sub', title: c.reject_reason || '', text: notes.join(', ') }) : null];
  }

  // --------------------------------------------------------------- fleet --
  function buildFleet() {
    if (C.fleetRps) return;
    const parent = $('fleet-charts');
    timeChart(parent, 'fleetRps', 'Requests per second by machine', '', { series: [], stacked: true, format: fmt.rps, showTotal: true, tipOrder: 'reverse', height: 220 });
    timeChart(parent, 'fleetErrors', 'Error responses per second', 'all machines', {
      series: [{ key: 's4', label: 'Client errors (4xx)', color: 'series-4' }, { key: 's5', label: 'Server errors (5xx)', color: 'series-8' }],
      format: fmt.rps, height: 220 });
    timeChart(parent, 'fleetCpu', 'CPU busy by machine', '% of all cores', { series: [], format: fmt.pct, yMax: 100, area: false, height: 220 });
    timeChart(parent, 'fleetTraffic', 'Traffic sent', 'response bytes per second, all machines', {
      series: [{ key: 'bps', label: 'Sent', color: 'series-3' }], format: fmt.rate, bytes: true, height: 220 });
    const tables = $('fleet-tables');
    kindLegend($('fleet-origin-legend'));
    buildOriginCards('fleet', tables);
    tableCard(tables, 'fleetAgents', 'User agents', '', null, true);
  }
  async function loadFleetSeries() {
    buildFleet();
    const data = await api(`api/series?client=all&range=${state.range}`);
    const ranked = data.clients.slice().sort((a, b) => b.requests - a.requests);
    const shown = ranked.slice(0, 7);
    const rest = ranked.slice(7);
    const series = shown.map((c, i) => ({ key: c.id, label: c.name, color: 'series-' + (i + 1) }));
    const values = {};
    for (const c of shown) values[c.id] = c.rps.map((v) => v || 0);
    if (rest.length) {
      series.push({ key: 'other', label: `${rest.length} others`, color: 'muted' });
      values.other = data.t.map((_, i) => rest.reduce((acc, c) => acc + (c.rps[i] || 0), 0));
    }
    C.fleetRps.setSeries(series);
    setTime('fleetRps', data.t, values, data.from, data.to);
    setTime('fleetErrors', data.t, data.series, data.from, data.to);
    setTime('fleetTraffic', data.t, data.series, data.from, data.to);
    const mean = (arr) => { const v = arr.filter((x) => x != null); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : 0; };
    const busiest = data.clients.slice().sort((a, b) => mean(b.cpu) - mean(a.cpu)).slice(0, 8);
    C.fleetCpu.setSeries(busiest.map((c, i) => ({ key: c.id, label: c.name, color: 'series-' + (i + 1) })));
    const cpu = {};
    for (const c of busiest) cpu[c.id] = c.cpu;
    setTime('fleetCpu', data.t, cpu, data.from, data.to);
    cards.fleetRps.sub.textContent = RANGE_LABEL[state.range];
  }
  async function loadFleetTables() {
    buildFleet();
    const [data] = await Promise.all([api(`api/tables?client=all&range=${state.range}`), loadOrigins('fleet')]);
    $('fleet-tables-note').textContent = `Added up over every machine, for ${RANGE_LABEL[state.range]} (counted from ${when(data.since)}). ` +
      'Click the heading of Requests, Traffic, Errors or Client types to put a list in that order, and once more to turn it around. ' +
      'The looking glass in front of a name shows that one origin or user agent only.';
    renderAgents(cards.fleetAgents.wrap, data);
  }

  // ------------------------------------------------------- origin tables --
  /* Three lists of where requests come from, on the Fleet view and on the Machine
     view. Each list is fetched on its own, in the order its heading asks for: the
     server does the sorting, because it only sends the top of each list and the top
     is a different set of origins in every order. */
  function buildOriginCards(scope, parent) {
    const names = ORIGIN_CARDS[scope];
    const o = state.origins[scope];
    tableCard(parent, names.asns, 'Networks (autonomous systems)', '');
    tableCard(parent, names.prefixes, 'Network prefixes', '');
    tableCard(parent, names.ips, 'Addresses', '', seg([['ips', 'One by one'], ['blocks', 'Grouped by /24 and /56']], o.level,
      (level) => { o.level = level; reloadOrigin(scope, 'ips'); }), true);
  }
  async function loadOrigin(scope, table) {
    const o = state.origins[scope];
    const sort = o.sort[table];
    // The addresses of one block are not grouped into blocks again.
    const level = table !== 'ips' ? table : scope === 'focus' && state.focus.kind === 'block' ? 'ips' : o.level;
    let who = scope === 'fleet' ? 'client=all' : `client=${state.client}&site=${encodeURIComponent(state.site)}`;
    if (scope === 'focus') who = `${focusWho()}&focus=${encodeURIComponent(focusText())}`;
    const ticket = (o.ticket[table] = (o.ticket[table] || 0) + 1);
    const data = await api(`api/origins?${who}&range=${state.range}&level=${level}&sort=${sort.by}&order=${sort.desc ? 'desc' : 'asc'}`);
    if (o.ticket[table] !== ticket) return;     // something else has been asked for since
    o.data[table] = data;
    renderOrigin(scope, table);
  }
  function loadOrigins(scope) {
    const tables = scope === 'focus' ? FOCUS_LISTS[state.focus.kind] : ORIGIN_TABLES;
    return Promise.all(tables.map((table) => loadOrigin(scope, table)));
  }
  /* After a click: dim the list until its new answer is there. */
  function reloadOrigin(scope, table) {
    const wrap = cards[ORIGIN_CARDS[scope][table]].wrap;
    wrap.classList.add('busy');
    loadOrigin(scope, table).then(() => showError(''), (e) => { wrap.classList.remove('busy'); showError(e.message); });
  }
  function sortOrigin(scope, table, by) {
    const sort = state.origins[scope].sort;
    // The heading that is already in charge turns its order around; any other one
    // starts the way that is most useful for it.
    sort[table] = sort[table].by === by ? { by, desc: !sort[table].desc } : { by, desc: LARGEST_FIRST[by] };
    reloadOrigin(scope, table);
  }
  function renderOrigin(scope, table) {
    const data = state.origins[scope].data[table];
    const card = cards[ORIGIN_CARDS[scope][table]];
    if (!data || !card) return;
    if (scope === 'focus' && data.focus !== focusText()) return;      // an answer for an earlier filter
    card.wrap.classList.remove('busy');
    // The thin bar under each name: the origin's share of everything in the period,
    // in bytes when the list is in order of traffic and in requests otherwise.
    const share = (r) => (data.sort === 'bytes' ? pct(r.bytes, data.total.bytes) : pct(r.reqs, data.total.reqs));
    const network = (r) => r.as_name + (r.asn > 0 ? ' · AS' + r.asn : '');
    const col = {
      reqs: { label: 'Requests', num: true, sort: 'reqs', sortTitle: 'Sort by the number of requests.', cell: (r) => fmt.compact(r.reqs) },
      bytes: { label: 'Traffic', num: true, sort: 'bytes', sortTitle: 'Sort by the amount of traffic sent back.', cell: (r) => fmt.bytes(r.bytes) },
      errors: { label: 'Errors', num: true, sort: 'errors', sortTitle: 'Sort by the share of requests that were answered with an error (4xx or 5xx).',
                cell: (r) => fmt.pct(pct(r.e4 + r.e5, r.reqs)) },
      types: { label: 'Client types', sort: 'types', sortTitle: TYPES_SORT_TITLE, cell: mixBar },
      agents: { label: 'User agents', num: true, cell: (r) => (r.agents_capped ? '150+' : r.agents) },
      fake: { label: 'Faked', num: true, cell: (r) => (r.fake ? fmt.compact(r.fake) : '–') },
    };
    const columns = {
      asns: [
        { label: 'Network', cls: 'key', cell: (r) => keyCell(r.as_name, r.asn > 0 ? 'AS' + r.asn : '', share(r), null, zoomButton('asn', r.asn)) },
        col.reqs, col.bytes, { label: 'Prefixes', num: true, cell: (r) => fmt.compact(r.prefixes) }, col.errors, col.types],
      prefixes: [
        { label: 'Prefix', cls: 'key', cell: (r) => keyCell(r.prefix, network(r), share(r), null, zoomButton('prefix', r.prefix)) },
        col.reqs, col.bytes, { label: 'Addresses', num: true, cell: (r) => fmt.compact(r.ips) }, col.errors, col.types],
      ips: [
        { label: 'Address', cls: 'key', cell: (r) => keyCell(r.ip, (r.known ? r.known + ' · ' : '') + network(r), share(r), null, zoomButton('ip', r.ip)) },
        col.reqs, col.bytes, col.errors, { label: 'Avg time', num: true, cell: (r) => fmt.ms(r.avg_ms) }, col.agents, col.fake, col.types],
      blocks: [
        { label: 'Block', cls: 'key', cell: (r) => keyCell(r.block, network(r), share(r), null, zoomButton('block', r.block)) },
        col.reqs, col.bytes, col.errors, { label: 'Addresses', num: true, cell: (r) => fmt.compact(r.ips) }, col.agents, col.fake, col.types],
    }[data.level].filter((c) => !(c === col.agents && scope === 'focus' && isAgentFocus(state.focus)));
    renderTable(card.wrap, columns, data.rows, {
      cls: 'origins', sort: { by: data.sort, desc: data.order === 'desc' }, onSort: (by) => sortOrigin(scope, table, by),
      empty: data.min_requests ? `No origin with ${data.min_requests} requests or more in this period` : 'Nothing to show yet',
    });
    // Sorting by a share leaves out origins too small for a share to mean much.
    card.sub.textContent = `counted from ${when(data.since)}` + (data.min_requests ? `, ${data.min_requests} requests or more` : '');
  }
  function renderAgents(target, data) {
    const total = Object.values(data.verdicts || {}).reduce((acc, v) => acc + v.reqs, 0) || 1;
    renderTable(target, [
      { label: 'User agent', cls: 'key', cell: (r) => keyCell(r.agent, KIND_LABEL[r.verdict], pct(r.reqs, total), null, zoomButton('agent', r.agent)) },
      { label: 'Kind', cell: (r) => h('span', { class: 'pill ' + (r.verdict === 'fake' ? 'critical' : r.verdict === 'browser' ? 'ok' : 'notice'), text: KIND_LABEL[r.verdict] }) },
      { label: 'Requests', num: true, cell: (r) => fmt.compact(r.reqs) },
      { label: 'Share', num: true, cell: (r) => fmt.pct(pct(r.reqs, total)) },
      { label: 'Traffic', num: true, cell: (r) => fmt.bytes(r.bytes) },
    ], data.agents);
  }

  // ------------------------------------------------------------- machine --
  let machineTiles = null;
  function buildMachine() {
    if (C.rps) return;
    const row = $('machine-tiles');
    machineTiles = {
      rps: tile(row, 'rps', 'Requests per second', true),
      requests: tile(row, 'requests', 'Requests'),
      unique: tile(row, 'unique', 'Unique clients'),
      latency: tile(row, 'latency', 'Processing time (95th percentile)'),
      errors: tile(row, 'errors', 'Server errors (5xx)'),
      cpu: tile(row, 'cpu', 'CPU busy'),
      mem: tile(row, 'mem', 'Memory in use'),
      fake: tile(row, 'fake', 'Faked user agents'),
    };

    const sys = $('system-charts');
    timeChart(sys, 'cpu', 'CPU utilization', '% of all cores', { stacked: true, format: fmt.pct, yMax: 100, showTotal: true, tipOrder: 'reverse', series: [
      { key: 'user', label: 'User', color: 'series-1' }, { key: 'system', label: 'System', color: 'series-2' },
      { key: 'iowait', label: 'I/O wait', color: 'series-4' }, { key: 'steal', label: 'Steal', color: 'series-5' }] });
    timeChart(sys, 'load', 'Load average', 'runnable and waiting tasks', { format: fmt.num, area: false, series: [
      { key: 'load1', label: '1 min', color: 'series-1' }, { key: 'load5', label: '5 min', color: 'series-3' },
      { key: 'load15', label: '15 min', color: 'series-7' }] });
    timeChart(sys, 'mem', 'Memory', 'used, and file cache', { stacked: true, format: fmt.bytes, bytes: true, tipOrder: 'reverse', series: [
      { key: 'mem_used', label: 'Used', color: 'series-1' }, { key: 'mem_cached', label: 'Cache and buffers', color: 'series-3' }] });
    const heat = makeCard(sys, 'cores', 'Per-core utilization', 'each row is one core', { span2: true });
    C.cores = new Heatmap(heat.body, { max: 100, format: fmt.pct, height: 200, rowLabel: (i, long) => (long ? 'Core ' + i : String(i)) });
    timeChart(sys, 'net', 'Network', 'bytes per second, all interfaces', { format: fmt.rate, bytes: true, area: false, series: [
      { key: 'rx', label: 'Received', color: 'series-3' }, { key: 'tx', label: 'Sent', color: 'series-1' }] });
    timeChart(sys, 'disk', 'Disk', 'bytes per second, all disks', { format: fmt.rate, bytes: true, area: false, series: [
      { key: 'disk_read', label: 'Read', color: 'series-7' }, { key: 'disk_write', label: 'Written', color: 'series-2' }] });
    timeChart(sys, 'apacheCpu', 'Apache CPU', 'cores busy (1 = one full core)', { format: fmt.cores, series: [
      { key: 'apache_cpu', label: 'httpd / apache2', color: 'series-2' }], legend: true });
    timeChart(sys, 'apacheMem', 'Apache memory', 'resident memory of all processes', { format: fmt.bytes, bytes: true, series: [
      { key: 'apache_rss', label: 'httpd / apache2', color: 'series-2' }], legend: true });

    const vis = $('visitor-charts');
    timeChart(vis, 'rps', 'Requests per second', '', { format: fmt.rps, series: [
      { key: 'rps', label: 'Average', color: 'series-1' }, { key: 'peak_rps', label: 'Busiest single second', color: 'series-2', fill: false }] });
    timeChart(vis, 'latency', 'Processing time', 'how long Apache took to answer', { format: fmt.ms, area: false, series: [
      { key: 'p50_ms', label: 'Median', color: 'series-3' }, { key: 'avg_ms', label: 'Average', color: 'series-1' },
      { key: 'p95_ms', label: '95th percentile', color: 'series-4' }, { key: 'p99_ms', label: '99th percentile', color: 'series-8' }] });
    timeChart(vis, 'classes', 'Responses by status class', 'per second', { stacked: true, format: fmt.rps, showTotal: true, tipOrder: 'reverse', series: [
      { key: 's2', label: '2xx', color: 'series-3' }, { key: 's3', label: '3xx', color: 'series-1' },
      { key: 's4', label: '4xx', color: 'series-4' }, { key: 's5', label: '5xx', color: 'series-8' }] });
    timeChart(vis, 'errors', 'Error responses', 'per second', { format: fmt.rps, series: [
      { key: 's4', label: 'Client errors (4xx)', color: 'series-4' }, { key: 's5', label: 'Server errors (5xx)', color: 'series-8' }] });
    timeChart(vis, 'unique', 'Unique clients', '', { format: fmt.compact, integer: true, series: [
      { key: 'unique', label: 'Distinct addresses', color: 'series-7' }], legend: true });
    timeChart(vis, 'traffic', 'Traffic sent', 'response bytes per second', { format: fmt.rate, bytes: true, series: [
      { key: 'bps', label: 'Sent', color: 'series-3' }], legend: true });
    const bars = $('visitor-bars');
    barChart(bars, 'status', 'Status codes', '', { format: fmt.compact, categoryLabel: 'Status', valueLabel: 'Requests' });
    barChart(bars, 'methods', 'Methods and protocols', '', { format: fmt.compact, color: 'series-7', categoryLabel: 'Method or protocol', valueLabel: 'Requests' });
    barChart(bars, 'histogram', 'Processing time distribution', 'requests by how long they took', { format: fmt.compact, color: 'series-3', categoryLabel: 'Up to', valueLabel: 'Requests' });

    kindLegend($('origin-legend'));
    buildOriginCards('machine', $('origin-tables'));

    buildAgentShare($('agent-share'));
    const agents = $('agent-charts');
    timeChart(agents, 'kinds', 'Requests by client type', 'per second', { stacked: true, format: fmt.rps, showTotal: true, tipOrder: 'reverse',
      series: KINDS.map((k) => ({ key: 'v_' + k.key, label: k.label, color: k.color })) }, { span2: true });
    barChart(agents, 'kindTotals', 'Client types in this period', '', { format: fmt.compact, categoryLabel: 'Client type', valueLabel: 'Requests' });
    const at = $('agent-tables');
    tableCard(at, 'agents', 'User agents', 'by family and version');
    tableCard(at, 'uaFake', 'Faked user agent strings', 'the exact text that was sent');
    tableCard(at, 'reasons', 'Why requests were flagged as faked', '');
    tableCard(at, 'uaStrings', 'Most common user agent strings', '');

    const content = $('content-tables');
    tableCard(content, 'uris', 'Most requested paths', 'query strings are not recorded');
    tableCard(content, 'urisSlow', 'Slowest paths', 'by average processing time, 5 requests or more');
    tableCard(content, 'hosts', 'Host headers', 'what visitors asked for, on the whole machine');
    tableCard(content, 'countries', 'Countries', 'from the geo_country field in the log');
  }

  function renderMachineNow() {
    if (!machineTiles || state.client === 'all') return;
    const c = clientInfo(state.client);
    if (!c) return;
    if (!state.site) {
      setTile(machineTiles.cpu, fmt.pct(c.cpu), c.load == null ? '' : `load ${fmt.num(c.load)}`, c.cpu);
      setTile(machineTiles.mem, fmt.pct(c.mem), state.memNote || '', c.mem);
    }
  }

  async function loadSites() {
    // The menu holds the sites that had requests in the chosen period, so it changes
    // with the period. A site that is being looked at stays in it even when it has
    // gone quiet, or the menu would no longer say what the page shows.
    const client = state.client, range = state.range;
    const data = await api(`api/sites?client=${client}&range=${range}`);
    if (client !== state.client || range !== state.range) return;   // answered too late
    const picker = $('pick-site');
    picker.replaceChildren(h('option', { value: '', text: `All sites (${data.sites.length})` }),
      ...data.sites.map((s) => h('option', { value: s.site, text: s.site })));
    if (state.site && !data.sites.some((s) => s.site === state.site)) {
      picker.append(h('option', { value: state.site, text: `${state.site} (no requests in this period)` }));
    }
    picker.value = state.site;
    picker.title = `Sites with requests in ${RANGE_LABEL[range]}`;
  }

  async function loadMachineSeries() {
    buildMachine();
    const data = await api(`api/series?client=${state.client}&site=${encodeURIComponent(state.site)}&range=${state.range}`);
    const x0 = data.from, x1 = data.to, s = data.series, sys = data.system, tot = data.totals || {};
    for (const name of ['rps', 'latency', 'classes', 'errors', 'unique', 'traffic', 'kinds']) setTime(name, data.t, s, x0, x1);
    cards.rps.sub.textContent = data.step >= 60 ? `averaged over ${data.step / 60}-minute steps` : `one point every ${data.step} seconds`;
    cards.unique.sub.textContent = data.step >= 60 ? `per ${data.step / 60}-minute step` : `per ${data.step}-second step`;
    $('visitors-note').textContent = `${state.site || 'All sites on this machine'}, ${RANGE_LABEL[state.range]}. ` +
      'Processing time is what Apache logged for each request, from the first byte in to the last byte out.';

    if (!state.site) {
      for (const name of ['cpu', 'load', 'mem', 'net', 'disk', 'apacheCpu', 'apacheMem']) setTime(name, sys.t, sys, x0, x1);
      C.cores.setData(sys.t, data.cores, x0, x1);
      fillChartTable('cores');
      cards.cpu.sub.textContent = sys.ncpu ? `% of all ${sys.ncpu} cores` : '% of all cores';
      cards.cores.sub.textContent = sys.ncpu ? `${sys.ncpu} cores, each row is one` : 'each row is one core';
      const procs = last(sys.apache_procs);
      cards.apacheCpu.sub.textContent = 'cores busy (1 = one full core)' + (procs != null ? `, ${fmt.num(procs)} processes` : '');
      state.memNote = sys.mem_total ? `${fmt.bytes(last(sys.mem_used))} of ${fmt.bytes(sys.mem_total)}` : '';
    } else {
      setTile(machineTiles.cpu, '–', 'shown for the whole machine only');
      setTile(machineTiles.mem, '–', 'shown for the whole machine only');
    }

    const nowRps = last(s.rps);
    setTile(machineTiles.rps, fmt.rps(nowRps), `average ${fmt.rps(tot.avg_rps)}, busiest second ${fmt.compact(tot.peak_rps)}`);
    setTile(machineTiles.requests, fmt.compact(tot.requests), `${fmt.bytes(tot.bytes)} sent in ${RANGE_LABEL[state.range]}`);
    setTile(machineTiles.unique, fmt.compact(tot.unique), `distinct addresses in ${RANGE_LABEL[state.range]}`);
    setTile(machineTiles.latency, fmt.ms(tot.p95_ms), `median ${fmt.ms(tot.p50_ms)}, 99th ${fmt.ms(tot.p99_ms)}`);
    setTile(machineTiles.errors, fmt.compact(tot.errors_5xx),
      `${fmt.pct(pct(tot.errors_5xx, tot.requests))} of requests; ${fmt.compact(tot.errors_4xx)} were 4xx`);
    machineTiles.errors.value.classList.toggle('delta-bad', pct(tot.errors_5xx, tot.requests) > 5);
    const v = tot.verdicts || {};
    setTile(machineTiles.fake, fmt.pct(pct(v.fake || 0, tot.requests)), `${fmt.compact(v.fake || 0)} requests in this period`);
    renderMachineNow();

    C.status.setData(Object.entries(tot.status || {}).map(([code, n]) => ({ label: code, value: n })));
    C.methods.setData([...Object.entries(tot.methods || {}), ...Object.entries(tot.protocols || {})]
      .sort((a, b) => b[1] - a[1]).slice(0, 12).map(([name, n]) => ({ label: name, value: n })));
    const edges = data.histogram_edges_ms;
    const hist = tot.histogram || [];
    let first = hist.findIndex((n) => n > 0);
    if (first < 0) first = 0;
    C.histogram.setData(hist.slice(first).map((n, i) => ({ label: fmt.ms(edges[first + i]).replace(' ', ''), title: 'up to ' + fmt.ms(edges[first + i]), value: n })));
    C.kindTotals.setData(KINDS.map((k) => ({ label: k.label.split(' ')[0], title: k.label, value: v[k.key] || 0 })));
    for (const name of ['status', 'methods', 'histogram', 'kindTotals']) fillChartTable(name);
  }

  /* One tall bar across the top of the user agent section: what share of the period
     each kind of client had, by requests or by traffic. */
  function buildAgentShare(parent) {
    const sub = h('span', { class: 'card-sub' });
    const pick = seg([['reqs', 'By requests'], ['bytes', 'By traffic']], state.shareBy, (by) => { state.shareBy = by; renderAgentShare(); });
    const bar = h('div', { class: 'segbar', role: 'img' });
    const legend = h('div', { class: 'legend' });
    parent.append(h('article', { class: 'card share-card' },
      h('header', { class: 'card-head' }, h('h3', { text: 'Share of each client type' }), sub, pick), bar, legend));
    cards.agentShare = { sub, bar, legend };
  }
  function renderAgentShare() {
    const card = cards.agentShare;
    const data = state.tables;
    if (!card || !data) return;
    const bytes = state.shareBy === 'bytes';
    const amount = (n) => (bytes ? fmt.bytes(n) : `${fmt.compact(n)} request${n === 1 ? '' : 's'}`);
    const counted = KINDS.map((k) => ({ kind: k, n: (data.verdicts[k.key] || {})[state.shareBy] || 0 }));
    const total = counted.reduce((sum, c) => sum + c.n, 0);
    card.sub.textContent = total
      ? `of ${bytes ? 'the traffic sent' : 'all requests'} in ${RANGE_LABEL[state.range]}, counted from ${when(data.since)}`
      : 'nothing was counted in this period';
    const pieces = [], keys = [], spoken = [];
    for (const { kind, n } of counted) {
      const part = pct(n, total);
      if (n) {
        // A slice too narrow for its number goes without; the legend below has it.
        const piece = h('div', { class: (kind.dark ? 'dark-text ' : '') + (part < 6 ? 'no-label' : ''),
                                 title: `${kind.label}: ${fmt.pct(part)} (${amount(n)})`, text: part < 6 ? '' : fmt.pct(part) });
        piece.style.flex = `${part} 1 0`;
        piece.style.background = kindColor(kind);
        pieces.push(piece);
      }
      if (!n && kind.key === 'other') continue;      // rarely there; say nothing when it is not
      const square = h('span', { class: 'key-rect' });
      square.style.background = kindColor(kind);
      keys.push(h('span', { class: 'legend-item' }, square, kind.label,
        h('span', { class: 'legend-value', text: fmt.pct(part) }), h('span', { class: 'legend-note', text: amount(n) })));
      spoken.push(`${kind.label} ${fmt.pct(part)}`);
    }
    card.bar.replaceChildren(...pieces);
    card.bar.setAttribute('aria-label', total ? 'Share of each client type: ' + spoken.join(', ') : 'No requests in this period');
    card.legend.replaceChildren(...keys);
  }

  function renderMachineTables(data) {
    state.tables = data;
    renderAgentShare();
    renderAgents(cards.agents.wrap, data);
    const fakeTotal = (data.verdicts.fake || {}).reqs || 1;
    renderTable(cards.uaFake.wrap, [
      { label: 'User agent', cls: 'key', cell: (r) => keyCell(r.ua || '(empty)', `${r.reason} · seen as ${r.agent}`, pct(r.reqs, fakeTotal), null, zoomButton('ua', r.ua)) },
      { label: 'Requests', num: true, cell: (r) => fmt.compact(r.reqs) },
      { label: 'Traffic', num: true, cell: (r) => fmt.bytes(r.bytes) },
    ], data.ua_fake, { empty: 'No faked user agents in this period' });
    renderTable(cards.reasons.wrap, [
      { label: 'Reason', cls: 'key', cell: (r) => { const cell = keyCell(r.label, r.explanation, pct(r.reqs, fakeTotal)); cell[1].classList.add('wrap'); return cell; } },
      { label: 'Requests', num: true, cell: (r) => fmt.compact(r.reqs) },
      { label: 'Share of faked', num: true, cell: (r) => fmt.pct(pct(r.reqs, fakeTotal)) },
    ], data.reasons, { empty: 'Nothing was flagged in this period' });
    const total = Object.values(data.verdicts || {}).reduce((acc, x) => acc + x.reqs, 0) || 1;
    renderTable(cards.uaStrings.wrap, [
      { label: 'User agent', cls: 'key', cell: (r) => keyCell(r.ua || '(empty)', KIND_LABEL[r.verdict] + (r.reason ? ' · ' + r.reason : ''), pct(r.reqs, total), null, zoomButton('ua', r.ua)) },
      { label: 'Requests', num: true, cell: (r) => fmt.compact(r.reqs) },
      { label: 'Traffic', num: true, cell: (r) => fmt.bytes(r.bytes) },
    ], data.ua_strings);
    const uriTotal = data.uris.reduce((acc, r) => acc + r.reqs, 0) || 1;
    const uriColumns = [
      { label: 'Path', cls: 'key', cell: (r) => keyCell(r.uri || '/', null, pct(r.reqs, uriTotal)) },
      { label: 'Requests', num: true, cell: (r) => fmt.compact(r.reqs) },
      { label: 'Avg time', num: true, cell: (r) => fmt.ms(r.avg_ms) },
      { label: 'Traffic', num: true, cell: (r) => fmt.bytes(r.bytes) },
      { label: 'Errors', num: true, cell: (r) => fmt.pct(pct(r.errs, r.reqs)) },
    ];
    renderTable(cards.uris.wrap, uriColumns, data.uris);
    renderTable(cards.urisSlow.wrap, uriColumns, data.uris_slow);
    const hostTotal = data.hosts.reduce((acc, r) => acc + r.reqs, 0) || 1;
    renderTable(cards.hosts.wrap, [
      { label: 'Host header', cls: 'key', cell: (r) => keyCell(r.host, null, pct(r.reqs, hostTotal)) },
      { label: 'Requests', num: true, cell: (r) => fmt.compact(r.reqs) },
      { label: 'Share', num: true, cell: (r) => fmt.pct(pct(r.reqs, hostTotal)) },
    ], data.hosts);
    const ccTotal = data.countries.reduce((acc, r) => acc + r.reqs, 0) || 1;
    renderTable(cards.countries.wrap, [
      { label: 'Country', cls: 'key', cell: (r) => keyCell(r.country, null, pct(r.reqs, ccTotal)) },
      { label: 'Requests', num: true, cell: (r) => fmt.compact(r.reqs) },
      { label: 'Share', num: true, cell: (r) => fmt.pct(pct(r.reqs, ccTotal)) },
    ], data.countries, { empty: 'No country information in the logs' });
  }
  async function loadMachineTables() {
    buildMachine();
    const [data] = await Promise.all([
      api(`api/tables?client=${state.client}&site=${encodeURIComponent(state.site)}&range=${state.range}`),
      loadOrigins('machine')]);
    renderMachineTables(data);
  }
  async function loadMachineFindings() {
    const data = await api(`api/findings?client=${state.client}&state=active`);
    const strip = $('machine-findings');
    strip.hidden = !data.findings.length;
    if (!data.findings.length) return;
    data.findings.sort(bySeverity);
    const items = data.findings.slice(0, 8).map((f) => h('li', {},
      h('span', { class: 'pill ' + f.severity, text: f.severity }), ' ', findingZoom(f),
      h('strong', { text: f.key }), ` (${f.details.as_name}): `, f.details.rules.map((r) => r.text).join('; ')));
    const more = data.findings.length > 8 ? h('li', {}, h('a', { href: '#findings', text: `and ${data.findings.length - 8} more` })) : null;
    strip.replaceChildren(h('h3', { text: `${data.findings.length} active finding${data.findings.length === 1 ? '' : 's'} on this machine` }),
      h('ul', {}, items, more));
  }

  // ---------------------------------------------- one origin or user agent --
  /* What the page shows while a filter is set: what that one origin or user agent
     did, on the selected machine or across all of them. It is drawn from the top
     lists, not from the data behind the other charts, so it comes in their steps:
     10 minutes, or whole days for the two long periods. */
  let focusTiles = null;
  const FOCUS_CHARTS = ['focusReqs', 'focusKinds', 'focusErrors', 'focusTraffic', 'focusTime'];
  function renderFocusHead() {
    const f = state.focus;
    $('focus-title').replaceChildren(h('span', { class: 'kind', text: FOCUS_KIND[f.kind] + ' ' }),
      h('span', { class: 'mono', text: focusLabel(f) }));
  }
  function buildFocus() {
    if (focusTiles) return;
    const row = $('focus-tiles');
    focusTiles = {
      reqs: tile(row, 'reqs', 'Requests', true),
      bytes: tile(row, 'bytes', 'Traffic sent'),
      errors: tile(row, 'errors', 'Error responses'),
      time: tile(row, 'time', 'Average processing time'),
      fake: tile(row, 'fake', 'Faked user agents'),
      places: tile(row, 'places', 'Seen on'),
    };
    const charts = $('focus-charts');
    timeChart(charts, 'focusReqs', 'Requests per minute', '', { format: fmt.compact, legend: false, series: [
      { key: 'rpm', label: 'Requests', color: 'series-1' }] });
    timeChart(charts, 'focusKinds', 'Requests by client type', 'per minute', { stacked: true, format: fmt.compact, showTotal: true, tipOrder: 'reverse',
      series: KINDS.map((k) => ({ key: 'v_' + k.key, label: k.label, color: k.color })) });
    timeChart(charts, 'focusErrors', 'Error responses', 'per minute', { format: fmt.compact, series: [
      { key: 'e4pm', label: 'Client errors (4xx)', color: 'series-4' }, { key: 'e5pm', label: 'Server errors (5xx)', color: 'series-8' }] });
    timeChart(charts, 'focusTraffic', 'Traffic sent', 'response bytes per second', { format: fmt.rate, bytes: true, legend: false, series: [
      { key: 'bps', label: 'Sent', color: 'series-3' }] });
    timeChart(charts, 'focusTime', 'Processing time', 'average per request', { format: fmt.ms, area: false, legend: false, series: [
      { key: 'avg_ms', label: 'Average', color: 'series-1' }] });
    kindLegend($('focus-origin-legend'));
    buildOriginCards('focus', $('focus-origins'));
    const tables = $('focus-tables');
    tableCard(tables, 'focusAgents', 'User agents', '');
    tableCard(tables, 'focusPlaces', 'Sites', '');
    tableCard(tables, 'focusPaths', 'Paths it asked for', 'query strings are not recorded', null, true);
  }
  async function loadFocus() {
    buildFocus();
    const text = focusText();
    const kind = state.focus.kind;
    // Only the origin lists that have something to say about this kind of thing.
    for (const table of ORIGIN_TABLES) cards[ORIGIN_CARDS.focus[table]].root.hidden = !FOCUS_LISTS[kind].includes(table);
    $('focus-origin-section').hidden = !FOCUS_LISTS[kind].length;
    cards.focusIps.root.querySelector('.seg').hidden = kind === 'block';
    const [data] = await Promise.all([
      api(`api/focus?${focusWho()}&range=${state.range}&focus=${encodeURIComponent(text)}`), loadOrigins('focus')]);
    if (text !== focusText()) return;       // the filter was changed or cleared meanwhile
    state.focusData = data;
    renderFocus(data);
  }
  function renderFocus(data) {
    const f = state.focus;
    if (!f || !focusTiles || data.focus !== focusText()) return;
    const fleet = state.view === 'fleet';
    const client = clientInfo(state.client);
    const about = data.about || {};
    const agentKind = isAgentFocus(f);
    const where = fleet ? 'across all machines' : `on ${client ? client.name : 'this machine'}` + (state.site ? `, site ${state.site}` : '');
    const mono = (text) => h('span', { class: 'mono', text });
    const network = () => [zoomButton('asn', about.asn), about.as_name + (about.asn > 0 ? ' · AS' + about.asn : '')];

    // One line on what it is, with a looking glass on everything it belongs to.
    const line = [];
    if (f.kind === 'ip') {
      line.push('In prefix ', zoomButton('prefix', about.prefix), mono(about.prefix), ' and block ',
        zoomButton('block', about.block), mono(about.block), ', announced by ', ...network(), '. ');
      if (about.known) line.push(`Known as ${about.known}. `);
    } else if (f.kind === 'asn') {
      line.push(about.as_name + '. ');
    } else if (!agentKind && about.asn != null) {
      line.push(f.kind === 'prefix' ? 'Announced by ' : 'In the network of ', ...network(), '. ');
    } else if (f.kind === 'ua' && about.agent) {
      line.push('Churn reads this string as ', zoomButton('agent', about.agent), mono(about.agent), '. ');
    } else if (f.kind === 'agent') {
      line.push('Every user agent string that Churn reads as this one. The strings themselves are in the list further down. ');
    }
    line.push(`Shown ${where}, for ${RANGE_LABEL[state.range]}.`);
    $('focus-about').replaceChildren(...line);
    $('focus-note').textContent =
      `Counted in ${data.step >= 86400 ? 'whole days (UTC)' : '10-minute steps'} from ${when(data.since)}. ` +
      'Churn keeps the busiest origins and user agents of every step, so something that was small at the time has gaps here. ' +
      `Which address sent which user agent, and asked for which path, is kept for the busiest combinations only, so the ${agentKind ? 'origins' : 'user agents'} ` +
      'and the paths listed below can add up to less than the total. Status codes and countries are not recorded per origin or per user agent.';

    const t = data.totals;
    const places = fleet ? data.machines : data.sites;
    if (!t) {
      for (const one of Object.values(focusTiles)) setTile(one, '–', '');
      setTile(focusTiles.reqs, '0', `nothing recorded ${where} in ${RANGE_LABEL[state.range]}`);
    } else {
      setTile(focusTiles.reqs, fmt.compact(t.reqs), `${fmt.pct(pct(t.reqs, data.all.reqs))} of all requests ${where}`);
      setTile(focusTiles.bytes, fmt.bytes(t.bytes), `${fmt.pct(pct(t.bytes, data.all.bytes))} of all traffic`);
      setTile(focusTiles.errors, fmt.pct(pct(t.e4 + t.e5, t.reqs)),
        `${fmt.compact(t.e4)} client errors (4xx), ${fmt.compact(t.e5)} server errors (5xx)`);
      setTile(focusTiles.time, fmt.ms(t.avg_ms), 'per request');
      setTile(focusTiles.fake, fmt.pct(pct(t.fake, t.reqs)),
        `${fmt.compact(t.fake)} requests; client type score ${t.score > 0 ? '+' : ''}${t.score.toFixed(2)}`.replace('-', '−'));
      const noun = fleet ? 'machine' : 'site';
      setTile(focusTiles.places, `${places.length} ${noun}${places.length === 1 ? '' : 's'}`,
        places.length > 1 ? `most on ${fleet ? places[0].name : places[0].site}` : '');
    }
    focusTiles.errors.value.classList.toggle('delta-bad', !!t && pct(t.e4 + t.e5, t.reqs) > 50);

    for (const name of FOCUS_CHARTS) setTime(name, data.t, data.series, data.from, data.to);
    cards.focusReqs.sub.textContent = data.step >= 86400 ? 'averaged over each day' : 'averaged over 10-minute steps';

    $('focus-origin-head').textContent = agentKind ? 'Where it comes from' : f.kind === 'asn' ? 'Its prefixes and addresses' : 'Its addresses';
    $('focus-more-head').textContent = fleet ? 'User agents, machines and paths' : 'User agents, sites and paths';
    const total = t ? t.reqs : 1;
    const errors = { label: 'Errors', num: true, cell: (r) => fmt.pct(pct(r.e4 + r.e5, r.reqs)) };
    cards.focusAgents.title.textContent = agentKind ? 'The exact strings, and how they were judged' : 'User agents it sent';
    cards.focusAgents.sub.textContent = agentKind ? '' : 'its busiest combinations';
    renderTable(cards.focusAgents.wrap, [
      { label: 'User agent', cls: 'key', cell: (r) => keyCell(r.ua == null ? '(text not kept)' : r.ua || '(empty)',
        [r.agent, r.reason].filter(Boolean).join(' · '), pct(r.reqs, total), null,
        r.ua == null || (f.kind === 'ua' && r.ua === f.key) ? null : zoomButton('ua', r.ua)) },
      { label: 'Kind', cell: (r) => h('span', { class: 'pill ' + (r.verdict === 'fake' ? 'critical' : r.verdict === 'browser' ? 'ok' : 'notice'), text: KIND_LABEL[r.verdict] }) },
      { label: 'Requests', num: true, cell: (r) => fmt.compact(r.reqs) },
      { label: 'Traffic', num: true, cell: (r) => fmt.bytes(r.bytes) },
      errors,
    ], data.agents, { empty: 'Nothing recorded in this period' });

    const placeColumns = (first) => [first,
      { label: 'Requests', num: true, cell: (r) => fmt.compact(r.reqs) },
      { label: 'Traffic', num: true, cell: (r) => fmt.bytes(r.bytes) },
      errors,
      { label: 'Avg time', num: true, cell: (r) => fmt.ms(r.avg_ms) },
      { label: 'Client types', cell: mixBar }];
    const card = cards.focusPlaces;
    if (fleet) {
      card.title.textContent = 'Machines that saw it';
      card.sub.textContent = 'click a row to look at it on that machine';
      renderTable(card.wrap, placeColumns({ label: 'Machine', cls: 'key', cell: (r) => keyCell(r.name, null, pct(r.reqs, total)) }),
        data.machines, { onRow: (r) => go({ view: 'machine', client: r.client, site: '' }), empty: 'No machine saw it in this period' });
    } else {
      card.title.textContent = 'Sites it asked for';
      card.sub.textContent = state.site ? '' : 'click a row to narrow the page to that site';
      renderTable(card.wrap, placeColumns({ label: 'Site', cls: 'key', cell: (r) => keyCell(r.site, null, pct(r.reqs, total)) }),
        data.sites, { onRow: state.site ? null : (r) => go({ site: r.site }), empty: 'Nothing recorded in this period' });
    }
    renderTable(cards.focusPaths.wrap, [
      { label: 'Path', cls: 'key', cell: (r) => keyCell(r.uri || '/', null, pct(r.reqs, total)) },
      { label: 'Requests', num: true, cell: (r) => fmt.compact(r.reqs) },
      { label: 'Share', num: true, cell: (r) => fmt.pct(pct(r.reqs, total)) },
      { label: 'Avg time', num: true, cell: (r) => fmt.ms(r.avg_ms) },
      { label: 'Traffic', num: true, cell: (r) => fmt.bytes(r.bytes) },
      { label: 'Errors', num: true, cell: (r) => fmt.pct(pct(r.errs, r.reqs)) },
    ], data.paths, { empty: 'No paths recorded in this period. They are reported by clients recent enough to do so, from the day they were upgraded.' });
  }

  // ------------------------------------------------------------ findings --
  /* The looking glass of a finding opens the machine it was found on, narrowed to
     the origin it is about. */
  function findingZoom(f, more) {
    return zoomButton(f.level, f.level === 'asn' ? f.details.asn : f.key, more);
  }
  async function loadFindings() {
    const data = await api(`api/findings?client=all&state=${state.findingsState}`);
    const what = { ip: 'Address', prefix: 'Prefix', asn: 'Network' };
    data.findings.sort(bySeverity);
    renderTable($('findings-table'), [
      { label: 'Severity', cell: (f) => h('span', { class: 'pill ' + (f.active ? f.severity : 'off'), text: f.severity }) },
      { label: 'Machine', cell: (f) => h('a', { href: '#', text: f.client_name, onclick: (e) => { e.preventDefault(); go({ view: 'machine', client: f.client, site: '' }); } }) },
      { label: 'Origin', cell: (f) => [findingZoom(f, { view: 'machine', client: f.client, site: '' }), h('span', { class: 'mono', text: f.key }),
        h('span', { class: 'sub', text: `${what[f.level]} · ${f.details.as_name}` + (f.level !== 'asn' && f.details.asn > 0 ? ` · AS${f.details.asn}` : '') })] },
      { label: 'Why', cls: 'wrap', cell: (f) => f.details.rules.map((r) => h('div', { text: r.text })) },
      { label: 'Requests / min', num: true, cell: (f) => [fmt.compact(f.details.per_minute), h('span', { class: 'sub', text: 'peak ' + fmt.compact(f.details.peak_per_minute) })] },
      { label: 'Share', num: true, cell: (f) => fmt.pct(100 * f.details.share) },
      { label: 'First seen', cell: (f) => when(f.first_seen) },
      { label: 'Last seen', cell: (f) => (f.active ? ago(f.last_seen) : when(f.last_seen)) },
      { label: 'State', cell: (f) => h('span', { class: 'pill ' + (f.active ? 'warning' : 'off'), text: f.active ? 'active' : 'closed' }) },
    ], data.findings, { empty: state.findingsState === 'active' ? 'Nothing stands out right now.' : 'No findings on record.' });
  }

  // --------------------------------------------------------------- admin --
  async function act(method, path, body) {
    try {
      await adminCall(method, path, body);
      showError('');
    } catch (e) {
      showError(e.message);
    }
    state.loaded = {};
    await refresh(true);
  }
  async function loadAdmin() {
    const data = await api('api/admin/clients');
    const statePill = { approved: 'ok', suspended: 'off', pending: 'warning', denied: 'critical' };
    renderTable($('clients-table'), [
      { label: 'Name', cls: 'name', cell: (c) => [c.display_name, c.label ? h('span', { class: 'sub', text: 'reports as ' + c.name }) : null] },
      { label: 'Fingerprint', cls: 'mono', cell: (c) => h('span', { title: c.id, text: c.fingerprint }) },
      { label: 'State', cell: (c) => h('span', { class: 'pill ' + statePill[c.status], text: c.status }) },
      { label: 'Software', cell: (c) => [`v${c.version || '?'}`, h('span', { class: 'sub', text: c.os || '' })] },
      { label: 'Approved', cell: (c) => [when(c.approved_at), h('span', { class: 'sub', text: c.approved_by ? 'by ' + c.approved_by : '' })] },
      { label: 'Last heard from', cell: (c) => [ago(c.last_seen), h('span', { class: 'sub', text: c.remote ? 'from ' + c.remote : '' })] },
      { label: 'Packets since restart', num: true, cell: (c) => [fmt.compact(c.packets), c.rejected ? h('span', { class: 'sub', title: c.reject_reason, text: `${c.rejected} refused` }) : null] },
      { label: 'Stored data', num: true, cell: (c) => fmt.bytes(c.db_bytes) },
      { label: '', cls: 'actions', cell: (c) => [
        h('button', { class: 'btn', type: 'button', text: 'Rename', onclick: () => renameClient(c) }),
        c.status === 'approved'
          ? h('button', { class: 'btn', type: 'button', text: 'Suspend', onclick: () => act('POST', `api/admin/clients/${c.id}/suspend`) })
          : h('button', { class: 'btn', type: 'button', text: 'Resume', onclick: () => act('POST', `api/admin/clients/${c.id}/resume`) }),
        h('button', { class: 'btn danger', type: 'button', text: 'Remove', onclick: () => removeClient(c) })] },
    ], data.approved, { empty: 'No clients have been approved yet.' });

    const pendingColumns = (buttons) => [
      { label: 'Reports as', cls: 'name', cell: (c) => c.name || '(no name)' },
      { label: 'Fingerprint', cls: 'mono', cell: (c) => h('span', { title: c.id, text: c.fingerprint }) },
      { label: 'Asked from', cls: 'mono', cell: (c) => c.remote || '–' },
      { label: 'Software', cell: (c) => [`v${c.version || '?'}`, h('span', { class: 'sub', text: c.os || '' })] },
      { label: 'First asked', cell: (c) => when(c.first_seen) },
      { label: 'Last asked', cell: (c) => ago(c.last_register) },
      { label: '', cls: 'actions', cell: buttons },
    ];
    renderTable($('pending-table'), pendingColumns((c) => [
      h('button', { class: 'btn primary', type: 'button', text: 'Approve', onclick: () => act('POST', `api/admin/clients/${c.id}/approve`) }),
      h('button', { class: 'btn danger', type: 'button', text: 'Deny', onclick: () => act('POST', `api/admin/clients/${c.id}/deny`) })]),
      data.pending, { empty: 'Nobody is waiting for approval.' });
    renderTable($('denied-table'), pendingColumns((c) => [
      h('button', { class: 'btn', type: 'button', text: 'Approve after all', onclick: () => act('POST', `api/admin/clients/${c.id}/approve`) }),
      h('button', { class: 'btn', type: 'button', text: 'Forget', onclick: () => act('DELETE', `api/admin/clients/${c.id}`) })]),
      data.denied, { empty: 'No client has been denied.' });
  }
  async function renameClient(c) {
    const input = h('input', { type: 'text', value: c.label || '', placeholder: c.name, maxlength: 120 });
    const ok = await ask('Rename client', [
      h('p', { text: `Give ${c.name} a name of your own for the dashboard. Leave it empty to go back to the name the client reports.` }), input],
      [{ label: 'Cancel', value: false }, { label: 'Save', cls: 'primary', value: true }]);
    if (ok) await act('POST', `api/admin/clients/${c.id}/label`, { label: input.value });
  }
  async function removeClient(c) {
    const choice = await ask(`Remove ${c.display_name}?`, [
      h('p', { text: 'The client is taken off the approved list and the server stops accepting its data. If it is still running it will show up under Pending approvals again.' }),
      h('p', { text: `It has ${fmt.bytes(c.db_bytes)} of stored data. What should happen to that?` })],
      [{ label: 'Cancel', value: null },
       { label: 'Remove, keep the data file', value: 'keep' },
       { label: 'Remove and delete its data', cls: 'danger solid', value: 'purge' }]);
    if (choice) await act('DELETE', `api/admin/clients/${c.id}` + (choice === 'purge' ? '?purge=1' : ''));
  }

  // ------------------------------------------------------------- refresh --
  function due(key, seconds, force) {
    const now = Date.now();
    const context = [state.view, state.client, state.site, state.range, state.findingsState, focusText()].join('|');
    const entry = state.loaded[key];
    if (!force && entry && entry.context === context && now - entry.at < seconds * 1000 - 500) return false;
    state.loaded[key] = { at: now, context };
    return true;
  }
  let busy = false;
  async function refresh(force) {
    if (busy && !force) return;
    busy = true;
    try {
      await loadOverview();
      const jobs = [];
      if (focusOn()) {
        if (state.view === 'machine' && due('sites', 60, force)) jobs.push(loadSites());
        if (due('focus', TABLES_EVERY[state.range], force)) jobs.push(loadFocus());
      } else if (state.view === 'fleet') {
        if (due('fleetSeries', SERIES_EVERY[state.range], force)) jobs.push(loadFleetSeries());
        if (due('fleetTables', TABLES_EVERY[state.range] * 2, force)) jobs.push(loadFleetTables());
      } else if (state.view === 'machine' && state.client !== 'all') {
        if (due('sites', 60, force)) jobs.push(loadSites());
        if (due('series', SERIES_EVERY[state.range], force)) jobs.push(loadMachineSeries());
        if (due('tables', TABLES_EVERY[state.range], force)) jobs.push(loadMachineTables());
        if (due('machineFindings', 30, force)) jobs.push(loadMachineFindings());
      } else if (state.view === 'findings') {
        if (due('findings', 15, force)) jobs.push(loadFindings());
      } else if (state.view === 'clients' || state.view === 'pending') {
        if (due('admin', 10, force)) jobs.push(loadAdmin());
      }
      await Promise.all(jobs);
      showError('');
    } catch (e) {
      showError(e.message);
      $('live').className = 'live bad';
    } finally {
      busy = false;
    }
  }

  // ---------------------------------------------------------------- init --
  async function init() {
    for (const a of $('tabs').querySelectorAll('a')) {
      a.addEventListener('click', (e) => { e.preventDefault(); go({ view: a.dataset.view }); });
    }
    for (const b of $('range').querySelectorAll('button')) b.addEventListener('click', () => go({ range: b.dataset.range }));
    $('pick-client').addEventListener('change', (e) => {
      const client = e.target.value;
      go({ client, site: '', view: client === 'all' ? (state.view === 'machine' ? 'fleet' : state.view) : 'machine' });
    });
    $('pick-site').addEventListener('change', (e) => go({ site: e.target.value }));
    for (const id of ['focus-clear', 'focus-back']) $(id).addEventListener('click', () => go({ focus: null }));
    for (const b of $('findings-state').querySelectorAll('button')) {
      b.addEventListener('click', () => {
        for (const other of $('findings-state').children) other.setAttribute('aria-pressed', String(other === b));
        state.findingsState = b.dataset.state;
        refresh(true);
      });
    }
    $('theme-toggle').addEventListener('click', () => {
      const root = document.documentElement;
      const dark = root.getAttribute('data-theme') === 'dark' ||
        (!root.getAttribute('data-theme') && matchMedia('(prefers-color-scheme: dark)').matches);
      const next = dark ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      try { localStorage.setItem('churn-theme', next); } catch (e) { /* storage disabled */ }
      Charts.invalidateTheme();
      for (const chart of Object.values(C)) chart.render();
      if (state.overview && state.view === 'fleet') renderFleetOverview();
      if (state.tables && state.view === 'machine') renderMachineTables(state.tables);
      if (state.focusData && focusOn()) renderFocus(state.focusData);
    });
    window.addEventListener('hashchange', () => { readHash(); applyState(); refresh(true); });

    try {
      const me = await api('api/me');
      $('who').textContent = me.uid;
      $('dev-banner').hidden = !me.dev_login;
      $('footer').textContent = `Churn ${me.version}. Times are shown in your browser's time zone; daily totals are counted in UTC days.`;
    } catch (e) {
      showError(e.message);
    }
    readHash();
    try { await loadOverview(); } catch (e) { showError(e.message); }
    readHash();
    applyState();
    writeHash();
    await refresh(true);
    setInterval(() => { if (!document.hidden) refresh(false); }, 5000);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(false); });
  }

  init();
})();
