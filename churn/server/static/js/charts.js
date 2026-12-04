/* Tiny dependency-free canvas charts, first written for the PonEE stats dashboard and
   adapted for Churn (multi-day time axes).
 * TimeChart (lines / areas / stacked areas with crosshair), BarChart (columns),
 * Heatmap (rows x time), plus number formatters. Labels from data are always
 * inserted with textContent. */
'use strict';

(function (global) {
  const FONT = 'system-ui, -apple-system, "Segoe UI", Roboto, sans-serif';

  // ---------------------------------------------------------------- theme --
  let THEME = null;
  function readTheme() {
    const cs = getComputedStyle(document.documentElement);
    const g = (n) => cs.getPropertyValue(n).trim();
    return {
      surface: g('--surface-1'), grid: g('--grid'), axis: g('--axis'), muted: g('--muted'),
      text: g('--text-primary'), text2: g('--text-secondary'),
      series: [1, 2, 3, 4, 5, 6, 7, 8].map((i) => g('--series-' + i)),
      status: { good: g('--status-good'), warning: g('--status-warning'),
                serious: g('--status-serious'), critical: g('--status-critical') },
      seq: g('--seq').split(',').map((s) => s.trim()).filter(Boolean),
    };
  }
  function theme() { return THEME || (THEME = readTheme()); }
  function invalidateTheme() { THEME = null; }

  function color(spec) {
    const t = theme();
    if (!spec) return t.series[0];
    if (spec.startsWith('series-')) return t.series[(+spec.slice(7) - 1) % 8];
    if (spec.startsWith('status-')) return t.status[spec.slice(7)];
    if (spec === 'muted') return t.muted;
    return spec;
  }
  function rgb(hex) {
    const h = hex.replace('#', '');
    return [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16)];
  }
  function alpha(hex, a) {
    const [r, g, b] = rgb(hex);
    return `rgba(${r},${g},${b},${a})`;
  }
  function mix(a, b, f) {
    const x = rgb(a), y = rgb(b);
    return `rgb(${Math.round(x[0] + (y[0] - x[0]) * f)},${Math.round(x[1] + (y[1] - x[1]) * f)},${Math.round(x[2] + (y[2] - x[2]) * f)})`;
  }
  function seqColor(f) {
    const ramp = theme().seq;
    f = Math.max(0, Math.min(1, f));
    const pos = f * (ramp.length - 1);
    const i = Math.min(ramp.length - 2, Math.floor(pos));
    return mix(ramp[i], ramp[i + 1], pos - i);
  }

  // ----------------------------------------------------------- formatters --
  const nf0 = new Intl.NumberFormat(undefined, { maximumFractionDigits: 0 });
  const nf1 = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
  const nf2 = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 });
  const fmt = {
    num(v) { return v == null ? '–' : (Math.abs(v) < 10 && v % 1 ? nf2 : nf0).format(v); },
    compact(v) {
      if (v == null) return '–';
      const a = Math.abs(v);
      if (a < 10000) return a < 10 && v % 1 ? nf2.format(v) : nf0.format(v);
      if (a < 1e6) return nf1.format(v / 1e3) + 'K';
      if (a < 1e9) return nf1.format(v / 1e6) + 'M';
      return nf1.format(v / 1e9) + 'B';
    },
    bytes(v) {
      if (v == null) return '–';
      const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
      let i = 0;
      let x = Math.abs(v);
      while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
      return (v < 0 ? '-' : '') + (i === 0 ? nf0.format(x) : (x < 10 ? nf2 : nf1).format(x)) + ' ' + u[i];
    },
    rate(v) { return v == null ? '–' : fmt.bytes(v) + '/s'; },
    ms(v) {
      if (v == null) return '–';
      if (v >= 1000) return nf2.format(v / 1000) + ' s';
      if (v >= 100) return nf0.format(v) + ' ms';
      return nf1.format(v) + ' ms';
    },
    pct(v) { return v == null ? '–' : nf1.format(v) + '%'; },
    cores(v) { return v == null ? '–' : nf2.format(v); },
    rps(v) { return v == null ? '–' : (v < 10 ? nf2 : v < 100 ? nf1 : nf0).format(v); },
    dur(sec) {
      if (sec == null || !isFinite(sec)) return '–';
      sec = Math.max(0, Math.floor(sec));
      const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
      if (d) return `${d}d ${h}h`;
      if (h) return `${h}h ${m}m`;
      if (m) return `${m}m ${sec % 60}s`;
      return `${sec}s`;
    },
    time(t, withSec) {
      const d = new Date(t * 1000);
      const p = (n) => String(n).padStart(2, '0');
      return `${p(d.getHours())}:${p(d.getMinutes())}` + (withSec ? `:${p(d.getSeconds())}` : '');
    },
    axis(t, step, span) {
      if (step >= 86400) return new Date(t * 1000).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
      if (span > 86400 * 1.5) {
        const d = new Date(t * 1000);
        return d.toLocaleDateString(undefined, { weekday: 'short' }) + ' ' + fmt.time(t);
      }
      return fmt.time(t, step < 60);
    },
    datetime(t) {
      const d = new Date(t * 1000);
      return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) + ' ' + fmt.time(t, true);
    },
  };

  // ---------------------------------------------------------------- ticks --
  function niceStep(range, count) {
    if (range <= 0) return 1;
    const raw = range / Math.max(1, count);
    const mag = Math.pow(10, Math.floor(Math.log10(raw)));
    const n = raw / mag;
    return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * mag;
  }
  function niceBytesStep(range, count) {
    if (range <= 0) return 1;
    const raw = range / Math.max(1, count);
    const unit = Math.pow(1024, Math.max(0, Math.floor(Math.log(raw) / Math.log(1024))));
    const n = raw / unit;
    const steps = [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024];
    return (steps.find((s) => s >= n) || 1024) * unit;
  }
  const TIME_STEPS = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400,
                      172800, 432000, 604800];
  function timeTicks(x0, x1, maxTicks) {
    const span = x1 - x0;
    const step = TIME_STEPS.find((s) => span / s <= maxTicks) || 604800;
    const tz = -new Date(x0 * 1000).getTimezoneOffset() * 60;
    const first = Math.ceil((x0 + tz) / step) * step - tz;
    const ticks = [];
    for (let t = first; t <= x1; t += step) ticks.push(t);
    return { ticks, step };
  }

  function lowerBound(arr, x) {
    let lo = 0, hi = arr.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (arr[mid] < x) lo = mid + 1; else hi = mid; }
    return lo;
  }

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  // ------------------------------------------------------------- base class --
  class CanvasChart {
    constructor(container, opts) {
      this.opts = opts;
      this.container = container;
      this.wrap = el('div', 'plot');
      this.canvas = el('canvas');
      this.canvas.tabIndex = 0;
      this.tip = el('div', 'tooltip');
      this.tip.hidden = true;
      this.wrap.append(this.canvas, this.tip);
      this.wrap.style.height = (opts.height || 180) + 'px';
      this.ctx = this.canvas.getContext('2d');
      this.w = 0;
      this.h = 0;
      this.hover = null;
      this.ro = new ResizeObserver(() => this.resize());
      this.ro.observe(this.wrap);
      this.canvas.addEventListener('pointermove', (e) => this.onPointer(e));
      this.canvas.addEventListener('pointerleave', () => { this.hover = null; this.tip.hidden = true; this.render(); });
      this.canvas.addEventListener('focus', () => this.onFocus());
      this.canvas.addEventListener('blur', () => { this.hover = null; this.tip.hidden = true; this.render(); });
      this.canvas.addEventListener('keydown', (e) => this.onKey(e));
    }
    resize() {
      const r = this.wrap.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      if (!r.width) return;
      this.w = r.width;
      this.h = r.height;
      this.canvas.width = Math.round(r.width * dpr);
      this.canvas.height = Math.round(r.height * dpr);
      this.canvas.style.width = r.width + 'px';
      this.canvas.style.height = r.height + 'px';
      this.render();
    }
    begin() {
      const ctx = this.ctx;
      const dpr = window.devicePixelRatio || 1;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, this.w, this.h);
      ctx.font = `11px ${FONT}`;
      ctx.textBaseline = 'middle';
      return ctx;
    }
    emptyText(msg) {
      const ctx = this.ctx;
      ctx.fillStyle = theme().muted;
      ctx.textAlign = 'center';
      ctx.font = `12px ${FONT}`;
      ctx.fillText(msg, this.w / 2, this.h / 2);
    }
    showTip(x, y, title, rows) {
      const tip = this.tip;
      tip.replaceChildren();
      tip.append(el('div', 'tip-title', title));
      for (const r of rows) {
        const row = el('div', 'tip-row');
        if (r.color) {
          const key = el('span', r.rect ? 'key-rect' : 'key-line');
          key.style.background = r.color;
          row.append(key);
        }
        row.append(el('strong', null, r.value));
        if (r.label) row.append(el('span', 'tip-label', r.label));
        tip.append(row);
      }
      tip.hidden = false;
      const tw = tip.offsetWidth, th = tip.offsetHeight;
      let left = x + 14;
      if (left + tw > this.w) left = x - tw - 14;
      let top = Math.max(0, Math.min(this.h - th, y - th / 2));
      tip.style.left = Math.max(0, left) + 'px';
      tip.style.top = top + 'px';
    }
    onFocus() {}
    onKey() {}
  }

  // ------------------------------------------------------------ TimeChart --
  class TimeChart extends CanvasChart {
    /* opts: series [{key,label,color,fill}], stacked, format(v), bytes (nice byte ticks),
       yMax, minTop, refLines [{value,label}], gap (seconds), height, legend (bool), area (bool) */
    constructor(container, opts) {
      super(container, Object.assign({ height: 180, format: fmt.num, area: true }, opts));
      this.legendEl = el('div', 'legend');
      container.append(this.legendEl, this.wrap);
      this.t = [];
      this.data = {};
      this.x0 = 0;
      this.x1 = 1;
      this.setSeries(opts.series);
    }
    setSeries(series) {
      this.series = series;
      this.legendEl.replaceChildren();
      this.legendItems = {};
      const show = this.opts.legend != null ? this.opts.legend : series.length > 1;
      this.legendEl.hidden = !show;
      for (const s of series) {
        const item = el('span', 'legend-item');
        const key = el('span', this.opts.stacked ? 'key-rect' : 'key-line');
        key.style.background = color(s.color);
        const value = el('strong', 'legend-value', '');
        item.append(key, el('span', 'legend-label', s.label), value);
        this.legendEl.append(item);
        this.legendItems[s.key] = { key, value };
      }
    }
    setData(t, data, x0, x1) {
      this.t = t || [];
      this.data = data || {};
      this.x0 = x0;
      this.x1 = x1;
      this.render();
    }
    _visible() {
      const t = this.t;
      let i0 = Math.max(0, lowerBound(t, this.x0) - 1);
      let i1 = Math.min(t.length, lowerBound(t, this.x1 + 1e-6) + 1);
      return [i0, i1];
    }
    _value(key, i) {
      const arr = this.data[key];
      const v = arr ? arr[i] : null;
      return v == null || !isFinite(v) ? null : v;
    }
    render() {
      if (!this.w) return;
      const ctx = this.begin();
      const o = this.opts;
      const th = theme();
      const t = this.t;
      const [i0, i1] = this._visible();
      const S = this.series;
      // legend values = latest non-null value in view
      for (const s of S) {
        let v = null;
        for (let i = i1 - 1; i >= i0; i--) { v = this._value(s.key, i); if (v != null) break; }
        const li = this.legendItems[s.key];
        if (li) {
          li.value.textContent = v == null ? '' : o.format(v);
          li.key.style.background = color(s.color);
        }
      }
      if (i1 - i0 < 1 || !S.length) { this.emptyText(o.empty || 'No data yet'); return; }

      // scale
      let ymax = 0;
      for (let i = i0; i < i1; i++) {
        if (o.stacked) {
          let sum = 0;
          for (const s of S) sum += this._value(s.key, i) || 0;
          ymax = Math.max(ymax, sum);
        } else {
          for (const s of S) { const v = this._value(s.key, i); if (v != null && v > ymax) ymax = v; }
        }
      }
      for (const r of o.refLines || []) if (r.inScale !== false && r.value > ymax) ymax = r.value;
      let top;
      let step;
      if (o.yMax) { top = o.yMax; step = o.bytes ? niceBytesStep(top, 4) : niceStep(top, 4); }
      else {
        ymax = Math.max(ymax, o.minTop || 0) || 1;
        step = o.bytes ? niceBytesStep(ymax, 4) : niceStep(ymax, 4);
        if (o.integer) step = Math.max(1, step);
        top = Math.ceil(ymax / step) * step;
      }
      const ticks = [];
      for (let v = 0; v <= top + step * 1e-6; v += step) ticks.push(v);
      let padL = 0;
      for (const v of ticks) padL = Math.max(padL, ctx.measureText(o.format(v)).width);
      padL = Math.ceil(padL) + 10;
      let padR = 10;
      for (const r of o.refLines || []) padR = Math.max(padR, ctx.measureText(r.label).width + 8);
      const padT = 8, padB = 20;
      const pw = this.w - padL - padR, ph = this.h - padT - padB;
      const X = (x) => padL + ((x - this.x0) / (this.x1 - this.x0)) * pw;
      const Y = (v) => padT + (1 - v / top) * ph;
      this.geom = { padL, padR, padT, padB, pw, ph, X, Y, top };

      // grid & y labels
      ctx.lineWidth = 1;
      ctx.textAlign = 'right';
      for (const v of ticks) {
        const y = Math.round(Y(v)) + 0.5;
        ctx.strokeStyle = v === 0 ? th.axis : th.grid;
        ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(padL + pw, y); ctx.stroke();
        ctx.fillStyle = th.muted;
        ctx.fillText(o.format(v), padL - 6, y);
      }
      // x labels
      const { ticks: xt, step: xs } = timeTicks(this.x0, this.x1, Math.max(2, Math.floor(pw / 72)));
      ctx.textAlign = 'center';
      ctx.fillStyle = th.muted;
      for (const x of xt) {
        const label = fmt.axis(x, xs, this.x1 - this.x0);
        const half = ctx.measureText(label).width / 2;
        if (X(x) - half < padL - 4 || X(x) + half > padL + pw + padR) continue;
        ctx.fillText(label, X(x), this.h - padB / 2 + 2);
      }

      // clip to plot
      ctx.save();
      ctx.beginPath(); ctx.rect(padL, padT - 2, pw, ph + 3); ctx.clip();
      const gap = o.gap || Infinity;
      const segs = [];  // [[start, end]] index ranges without gaps
      let start = i0;
      for (let i = i0 + 1; i < i1; i++) {
        if (t[i] - t[i - 1] > gap) { segs.push([start, i]); start = i; }
      }
      segs.push([start, i1]);

      ctx.lineJoin = 'round';
      ctx.lineCap = 'round';
      if (o.stacked) {
        const base = new Float64Array(i1 - i0);
        for (const s of S) {
          const c = color(s.color);
          const tops = new Float64Array(i1 - i0);
          for (let i = i0; i < i1; i++) tops[i - i0] = base[i - i0] + (this._value(s.key, i) || 0);
          for (const [a, b] of segs) {
            if (b - a < 1) continue;
            ctx.beginPath();
            for (let i = a; i < b; i++) { const x = X(t[i]), y = Y(tops[i - i0]); i === a ? ctx.moveTo(x, y) : ctx.lineTo(x, y); }
            for (let i = b - 1; i >= a; i--) ctx.lineTo(X(t[i]), Y(base[i - i0]));
            ctx.closePath();
            ctx.fillStyle = alpha(c, 0.14);
            ctx.fill();
            ctx.beginPath();
            for (let i = a; i < b; i++) { const x = X(t[i]), y = Y(tops[i - i0]); i === a ? ctx.moveTo(x, y) : ctx.lineTo(x, y); }
            ctx.strokeStyle = c;
            ctx.lineWidth = 2;
            ctx.stroke();
          }
          base.set(tops);
        }
      } else {
        for (const s of S) {
          const c = color(s.color);
          for (const [a, b] of segs) {
            // split further on nulls
            let runs = [];
            let run = [];
            for (let i = a; i < b; i++) {
              const v = this._value(s.key, i);
              if (v == null) { if (run.length) runs.push(run); run = []; } else run.push(i);
            }
            if (run.length) runs.push(run);
            for (const r of runs) {
              if (o.area && s.fill !== false) {
                ctx.beginPath();
                ctx.moveTo(X(t[r[0]]), Y(0));
                for (const i of r) ctx.lineTo(X(t[i]), Y(this._value(s.key, i)));
                ctx.lineTo(X(t[r[r.length - 1]]), Y(0));
                ctx.closePath();
                ctx.fillStyle = alpha(c, 0.10);
                ctx.fill();
              }
              ctx.beginPath();
              r.forEach((i, j) => { const x = X(t[i]), y = Y(this._value(s.key, i)); j ? ctx.lineTo(x, y) : ctx.moveTo(x, y); });
              if (r.length === 1) { ctx.arc(X(t[r[0]]), Y(this._value(s.key, r[0])), 1, 0, 7); }
              ctx.strokeStyle = c;
              ctx.lineWidth = 2;
              ctx.stroke();
            }
          }
        }
      }
      ctx.restore();

      // reference lines
      for (const r of o.refLines || []) {
        if (r.value > top) continue;
        const y = Math.round(Y(r.value)) + 0.5;
        ctx.strokeStyle = th.muted;
        ctx.lineWidth = 1;
        ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(padL + pw, y); ctx.stroke();
        ctx.fillStyle = th.muted;
        ctx.textAlign = 'left';
        ctx.fillText(r.label, padL + pw + 4, y);
      }

      // crosshair
      if (this.hover != null && this.hover >= i0 && this.hover < i1) {
        const i = this.hover;
        const x = Math.round(X(t[i])) + 0.5;
        ctx.strokeStyle = th.muted;
        ctx.lineWidth = 1;
        ctx.beginPath(); ctx.moveTo(x, padT); ctx.lineTo(x, padT + ph); ctx.stroke();
        let acc = 0;
        const rows = [];
        for (const s of S) {
          const v = this._value(s.key, i);
          const c = color(s.color);
          rows.push({ color: c, value: o.format(v), label: s.label, rect: o.stacked });
          if (v == null) continue;
          acc = o.stacked ? acc + v : v;
          ctx.beginPath();
          ctx.arc(X(t[i]), Y(acc), 4, 0, Math.PI * 2);
          ctx.fillStyle = c;
          ctx.fill();
          ctx.lineWidth = 2;
          ctx.strokeStyle = th.surface;
          ctx.stroke();
        }
        if (o.stacked && o.showTotal) rows.unshift({ value: o.format(acc), label: 'total' });
        const span = this.x1 - this.x0;
        this.showTip(X(t[i]), padT + ph / 2, span > 86400 ? fmt.datetime(t[i]) : fmt.time(t[i], span <= 3600 * 2),
                     (o.tipOrder === 'reverse') ? rows.reverse() : rows);
      } else {
        this.tip.hidden = true;
      }
    }
    onPointer(e) {
      if (!this.geom || !this.t.length) return;
      const r = this.canvas.getBoundingClientRect();
      const px = e.clientX - r.left;
      const { padL, pw } = this.geom;
      const tx = this.x0 + ((px - padL) / pw) * (this.x1 - this.x0);
      let i = lowerBound(this.t, tx);
      if (i > 0 && (i >= this.t.length || Math.abs(this.t[i - 1] - tx) < Math.abs(this.t[i] - tx))) i--;
      const [i0, i1] = this._visible();
      i = Math.max(i0, Math.min(i1 - 1, i));
      if (i !== this.hover) { this.hover = i; this.render(); }
    }
    onFocus() { if (this.t.length) { this.hover = this._visible()[1] - 1; this.render(); } }
    onKey(e) {
      if (this.hover == null) return;
      const [i0, i1] = this._visible();
      if (e.key === 'ArrowLeft') this.hover = Math.max(i0, this.hover - 1);
      else if (e.key === 'ArrowRight') this.hover = Math.min(i1 - 1, this.hover + 1);
      else return;
      e.preventDefault();
      this.render();
    }
    tableData(maxRows = 60) {
      const [i0, i1] = this._visible();
      const n = i1 - i0;
      const stride = Math.max(1, Math.ceil(n / maxRows));
      const span = this.x1 - this.x0;
      const rows = [];
      for (let i = i1 - 1; i >= i0; i -= stride) {
        rows.push([span > 86400 * 2 ? fmt.datetime(this.t[i]) : fmt.time(this.t[i], span <= 3600 * 2),
                   ...this.series.map((s) => this.opts.format(this._value(s.key, i)))]);
      }
      return { columns: ['Time', ...this.series.map((s) => s.label)], rows };
    }
  }

  // ------------------------------------------------------------- BarChart --
  class BarChart extends CanvasChart {
    /* items: [{label, value, tip: [{value,label}], partial}] */
    constructor(container, opts) {
      super(container, Object.assign({ height: 170, format: fmt.compact, color: 'series-1' }, opts));
      container.append(this.wrap);
      this.items = [];
    }
    setData(items) { this.items = items || []; this.render(); }
    render() {
      if (!this.w) return;
      const ctx = this.begin();
      const o = this.opts;
      const th = theme();
      const items = this.items;
      if (!items.length || !items.some((d) => d.value)) {
        if (!items.length) { this.emptyText(o.empty || 'No data yet'); return; }
      }
      let ymax = o.yMax || Math.max(1, ...items.map((d) => d.value || 0));
      const step = o.yMax ? niceStep(o.yMax, 4) : niceStep(ymax, 4);
      const top = o.yMax || Math.ceil(ymax / step) * step;
      const ticks = [];
      for (let v = 0; v <= top + step * 1e-6; v += step) ticks.push(v);
      let padL = 0;
      for (const v of ticks) padL = Math.max(padL, ctx.measureText(o.format(v)).width);
      padL = Math.ceil(padL) + 10;
      const padR = 6, padT = 14, padB = 20;
      const pw = this.w - padL - padR, ph = this.h - padT - padB;
      const slot = pw / items.length;
      const bw = Math.max(2, Math.min(24, slot - 2, slot * 0.72));
      const Y = (v) => padT + (1 - v / top) * ph;
      this.geom = { padL, pw, slot };

      ctx.lineWidth = 1;
      ctx.textAlign = 'right';
      for (const v of ticks) {
        const y = Math.round(Y(v)) + 0.5;
        ctx.strokeStyle = v === 0 ? th.axis : th.grid;
        ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(padL + pw, y); ctx.stroke();
        ctx.fillStyle = th.muted;
        ctx.fillText(o.format(v), padL - 6, y);
      }
      // x labels, thinned to fit
      const lw = Math.max(...items.map((d) => ctx.measureText(d.label).width)) + 10;
      const every = Math.max(1, Math.ceil(lw / slot));
      ctx.textAlign = 'center';
      ctx.fillStyle = th.muted;
      for (let i = items.length - 1; i >= 0; i -= every) {
        const half = ctx.measureText(items[i].label).width / 2;
        const x = Math.max(padL + half, Math.min(padL + pw - half, padL + slot * (i + 0.5)));
        ctx.fillText(items[i].label, x, this.h - padB / 2 + 2);
      }
      const c = color(o.color);
      let maxI = -1;
      items.forEach((d, i) => { if (maxI < 0 || (d.value || 0) > (items[maxI].value || 0)) maxI = i; });
      items.forEach((d, i) => {
        const v = d.value || 0;
        if (v <= 0) return;
        const x = padL + slot * (i + 0.5) - bw / 2;
        const y = Y(v);
        const h = Y(0) - y;
        const r = Math.min(4, h, bw / 2);
        ctx.beginPath();
        ctx.roundRect(x, y, bw, h, [r, r, 0, 0]);
        let fill = d.partial ? alpha(c, 0.45) : c;
        if (i === this.hover) fill = mix(c, th.surface, 0.3);
        ctx.fillStyle = fill;
        ctx.fill();
      });
      if (maxI >= 0 && items[maxI].value > 0 && o.labelMax !== false) {
        const d = items[maxI];
        ctx.fillStyle = th.text2;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'bottom';
        const lx = Math.max(padL + 16, Math.min(padL + pw - 16, padL + slot * (maxI + 0.5)));
        ctx.fillText(o.format(d.value), lx, Y(d.value) - 3);
        ctx.textBaseline = 'middle';
      }
      if (this.hover != null && items[this.hover]) {
        const d = items[this.hover];
        const rows = [{ color: c, rect: true, value: o.format(d.value || 0), label: o.valueLabel || '' }]
          .concat(d.tip || []);
        this.showTip(padL + slot * (this.hover + 0.5), padT + ph / 2, d.title || d.label, rows);
      } else {
        this.tip.hidden = true;
      }
    }
    onPointer(e) {
      if (!this.geom || !this.items.length) return;
      const r = this.canvas.getBoundingClientRect();
      const i = Math.floor((e.clientX - r.left - this.geom.padL) / this.geom.slot);
      const h = i >= 0 && i < this.items.length ? i : null;
      if (h !== this.hover) { this.hover = h; this.render(); }
    }
    onFocus() { if (this.items.length) { this.hover = this.items.length - 1; this.render(); } }
    onKey(e) {
      if (this.hover == null) return;
      if (e.key === 'ArrowLeft') this.hover = Math.max(0, this.hover - 1);
      else if (e.key === 'ArrowRight') this.hover = Math.min(this.items.length - 1, this.hover + 1);
      else return;
      e.preventDefault();
      this.render();
    }
    tableData() {
      const extra = (this.items[0] && this.items[0].tip) ? this.items[0].tip.map((r) => r.label) : [];
      return {
        columns: [this.opts.categoryLabel || 'Period', this.opts.valueLabel || 'Value', ...extra],
        rows: this.items.slice().reverse().map((d) => [d.title || d.label, this.opts.format(d.value || 0),
                                                       ...(d.tip || []).map((r) => r.value)]),
      };
    }
  }

  // -------------------------------------------------------------- Heatmap --
  class Heatmap extends CanvasChart {
    /* rows x time; values 0..max. opts: max, rowLabel(i), format */
    constructor(container, opts) {
      super(container, Object.assign({ height: 200, max: 100, format: fmt.pct, rowLabel: (i) => String(i) }, opts));
      container.append(this.wrap);
      const scale = el('div', 'heat-scale');
      this.scaleBar = el('span', 'heat-bar');
      scale.append(el('span', null, opts.format ? opts.format(0) : '0%'), this.scaleBar,
                   el('span', null, opts.format ? opts.format(opts.max || 100) : '100%'));
      container.append(scale);
      this.t = [];
      this.cols = [];
    }
    setData(t, cols, x0, x1) { this.t = t || []; this.cols = cols || []; this.x0 = x0; this.x1 = x1; this.render(); }
    render() {
      if (!this.w) return;
      const ctx = this.begin();
      const th = theme();
      const o = this.opts;
      const stops = th.seq.map((c, i) => `${c} ${Math.round(i / (th.seq.length - 1) * 100)}%`).join(',');
      this.scaleBar.style.background = `linear-gradient(90deg, ${stops})`;
      const t = this.t, cols = this.cols;
      const i0 = Math.max(0, lowerBound(t, this.x0) - 1);
      const i1 = Math.min(t.length, lowerBound(t, this.x1 + 1e-6) + 1);
      const R = cols.length ? Math.max(...cols.slice(i0, i1).map((c) => (c ? c.length : 0)), 0) : 0;
      if (i1 - i0 < 1 || !R) { this.emptyText('No data yet'); return; }
      const padL = 44, padR = 6, padT = 4, padB = 20;
      const pw = this.w - padL - padR, ph = this.h - padT - padB;
      const X = (x) => padL + ((x - this.x0) / (this.x1 - this.x0)) * pw;
      const rh = ph / R;
      this.geom = { padL, padT, pw, ph, rh, R, X };
      // median spacing for the last column's width
      const dts = [];
      for (let i = Math.max(i0 + 1, i1 - 10); i < i1; i++) dts.push(t[i] - t[i - 1]);
      const dtm = dts.length ? dts.sort((a, b) => a - b)[dts.length >> 1] : 2;
      ctx.save();
      ctx.beginPath(); ctx.rect(padL, padT, pw, ph); ctx.clip();
      for (let i = i0; i < i1; i++) {
        const col = cols[i];
        if (!col) continue;
        const xa = X(t[i] - dtm / 2);
        const next = i + 1 < t.length && t[i + 1] - t[i] <= dtm * 3 ? t[i + 1] : t[i] + dtm;
        const xb = X(next - dtm / 2);
        const w = Math.max(1, xb - xa + 0.5);
        for (let r = 0; r < col.length; r++) {
          ctx.fillStyle = seqColor((col[r] || 0) / o.max);
          ctx.fillRect(xa, padT + r * rh, w, Math.max(1, rh - (rh > 5 ? 1 : 0)));
        }
      }
      ctx.restore();
      ctx.fillStyle = th.muted;
      ctx.textAlign = 'right';
      const every = Math.max(1, Math.ceil(13 / rh));
      for (let r = 0; r < R; r += every) ctx.fillText(o.rowLabel(r), padL - 6, padT + (r + 0.5) * rh);
      const { ticks: xt, step: xs } = timeTicks(this.x0, this.x1, Math.max(2, Math.floor(pw / 72)));
      ctx.textAlign = 'center';
      for (const x of xt) ctx.fillText(fmt.axis(x, xs, this.x1 - this.x0), X(x), this.h - padB / 2 + 2);
      if (this.hover) {
        const { i, r } = this.hover;
        const col = cols[i];
        if (col && r < col.length) {
          const xa = X(t[i] - dtm / 2), xb = X(t[i] + dtm / 2);
          ctx.strokeStyle = th.text;
          ctx.lineWidth = 1.5;
          ctx.strokeRect(xa, padT + r * rh, Math.max(2, xb - xa), rh);
          this.showTip(X(t[i]), padT + (r + 0.5) * rh, (this.x1 - this.x0) > 86400 ? fmt.datetime(t[i]) : fmt.time(t[i], true),
                       [{ color: seqColor((col[r] || 0) / o.max), rect: true, value: o.format(col[r]), label: o.rowLabel(r, true) }]);
        }
      } else {
        this.tip.hidden = true;
      }
    }
    onPointer(e) {
      if (!this.geom) return;
      const rect = this.canvas.getBoundingClientRect();
      const { padL, padT, pw, rh, R } = this.geom;
      const px = e.clientX - rect.left, py = e.clientY - rect.top;
      const tx = this.x0 + ((px - padL) / pw) * (this.x1 - this.x0);
      let i = lowerBound(this.t, tx);
      if (i > 0 && (i >= this.t.length || Math.abs(this.t[i - 1] - tx) < Math.abs(this.t[i] - tx))) i--;
      const r = Math.floor((py - padT) / rh);
      const h = (r >= 0 && r < R && i >= 0 && i < this.t.length) ? { i, r } : null;
      if (JSON.stringify(h) !== JSON.stringify(this.hover)) { this.hover = h; this.render(); }
    }
    tableData() {
      const i = this.t.length - 1;
      const col = this.cols[i] || [];
      return { columns: ['Row', 'Latest'], rows: col.map((v, r) => [this.opts.rowLabel(r, true), this.opts.format(v)]) };
    }
  }

  global.Charts = { TimeChart, BarChart, Heatmap, fmt, color, theme, invalidateTheme, el, seqColor };
})(window);
