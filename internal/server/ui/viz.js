// Visual building blocks for the panel: sparklines, the activity chart,
// the risk gauge, the threat clock and the attack trail canvas.
"use strict";

window.Viz = (() => {
  const NS = "http://www.w3.org/2000/svg";
  const TAU = Math.PI * 2;
  const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
  let gid = 0;

  function svg(tag, attrs = {}, parent) {
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    if (parent) parent.appendChild(el);
    return el;
  }

  function gradient(defs, stops, vertical = true) {
    const id = "g" + (++gid);
    const g = svg("linearGradient", vertical ? { id, x1: 0, y1: 0, x2: 0, y2: 1 } : { id, x1: 0, y1: 0, x2: 1, y2: 0 }, defs);
    for (const [off, color, op = 1] of stops) svg("stop", { offset: off, "stop-color": color, "stop-opacity": op }, g);
    return `url(#${id})`;
  }

  // ---------- sparkline ----------
  function sparkline(el, values, color, { fill = true, bars = false } = {}) {
    el.replaceChildren();
    const w = 120, h = 40;
    el.setAttribute("viewBox", `0 0 ${w} ${h}`);
    el.setAttribute("preserveAspectRatio", "none");
    if (!values.length) return;
    const max = Math.max(1, ...values);
    const defs = svg("defs", {}, el);
    if (bars) {
      const bw = w / values.length;
      values.forEach((v, i) => {
        const bh = Math.max(1.5, (v / max) * (h - 6));
        svg("rect", { x: i * bw + bw * 0.18, y: h - bh, width: bw * 0.64, height: bh, rx: 1.5, fill: color, opacity: 0.35 + 0.65 * (v / max) }, el);
      });
      return;
    }
    const step = values.length > 1 ? w / (values.length - 1) : w;
    const pts = values.map((v, i) => [i * step, h - 3 - (v / max) * (h - 8)]);
    const line = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join("");
    if (fill) svg("path", { d: `${line}L${w} ${h}L0 ${h}Z`, fill: gradient(defs, [[0, color, 0.35], [1, color, 0]]) }, el);
    svg("path", { d: line, fill: "none", stroke: color, "stroke-width": 1.6, "vector-effect": "non-scaling-stroke", "stroke-linejoin": "round" }, el);
  }

  // ---------- activity chart ----------
  function activity(el, buckets, tip) {
    el.replaceChildren();
    const w = el.clientWidth || 800, h = el.clientHeight || 210;
    const pad = { l: 36, r: 10, t: 10, b: 24 };
    el.setAttribute("viewBox", `0 0 ${w} ${h}`);
    if (!buckets.length) return;
    const defs = svg("defs", {}, el);
    const max = Math.max(4, ...buckets.map(b => b.failed + b.invalid), ...buckets.map(b => b.accepted));
    const iw = w - pad.l - pad.r, ih = h - pad.t - pad.b;
    const x = i => pad.l + (buckets.length > 1 ? (i / (buckets.length - 1)) * iw : iw / 2);
    const y = v => pad.t + ih - (v / max) * ih;

    for (let k = 0; k <= 4; k++) {
      const v = Math.round((max * k) / 4), yy = y(v);
      svg("line", { x1: pad.l, x2: w - pad.r, y1: yy, y2: yy, class: "gridline" }, el);
      svg("text", { x: pad.l - 8, y: yy + 3, "text-anchor": "end", class: "axis" }, el).textContent = v;
    }
    const ticks = Math.min(7, buckets.length);
    for (let k = 0; k < ticks; k++) {
      const i = Math.round((k / Math.max(1, ticks - 1)) * (buckets.length - 1));
      const d = new Date(buckets[i].start);
      const label = buckets.length > 1 && new Date(buckets.at(-1).start) - new Date(buckets[0].start) > 2 * 864e5
        ? d.toLocaleDateString("en-US", { month: "short", day: "numeric" })
        : d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
      svg("text", { x: x(i), y: h - 6, "text-anchor": "middle", class: "axis" }, el).textContent = label;
    }

    const series = (key, color, area) => {
      const pts = buckets.map((b, i) => [x(i), y(typeof key === "function" ? key(b) : b[key])]);
      let d = "M" + pts[0].join(" ");
      for (let i = 1; i < pts.length; i++) {
        const [x0, y0] = pts[i - 1], [x1, y1] = pts[i], cx = (x0 + x1) / 2;
        d += `C${cx} ${y0} ${cx} ${y1} ${x1} ${y1}`;
      }
      if (area) svg("path", { d: `${d}L${pts.at(-1)[0]} ${pad.t + ih}L${pts[0][0]} ${pad.t + ih}Z`, fill: gradient(defs, [[0, color, 0.42], [1, color, 0.02]]) }, el);
      const p = svg("path", { d, fill: "none", stroke: color, "stroke-width": area ? 2 : 1.8, "stroke-linecap": "round", ...(area ? {} : { "stroke-dasharray": "0" }) }, el);
      return p;
    };
    series(b => b.failed + b.invalid, "#ff5a36", true);
    series("accepted", "#2fd4b4", false);

    const cursor = svg("line", { y1: pad.t, y2: pad.t + ih, stroke: "rgba(255,255,255,.25)", "stroke-dasharray": "3 3", opacity: 0 }, el);
    const hit = svg("rect", { x: pad.l, y: pad.t, width: iw, height: ih, fill: "transparent" }, el);
    hit.addEventListener("mousemove", ev => {
      const r = el.getBoundingClientRect();
      const px = ((ev.clientX - r.left) / r.width) * w;
      const i = Math.max(0, Math.min(buckets.length - 1, Math.round(((px - pad.l) / iw) * (buckets.length - 1))));
      cursor.setAttribute("x1", x(i)); cursor.setAttribute("x2", x(i)); cursor.setAttribute("opacity", 1);
      const b = buckets[i];
      tip?.show(ev, `<b>${new Date(b.start).toLocaleString("en-GB", { weekday: "short", hour: "2-digit", minute: "2-digit" })}</b><br><span class="muted">failed</span> ${b.failed} &nbsp; <span class="muted">invalid</span> ${b.invalid} &nbsp; <span class="muted">accepted</span> ${b.accepted}`);
    });
    hit.addEventListener("mouseleave", () => { cursor.setAttribute("opacity", 0); tip?.hide(); });
  }

  // ---------- risk gauge ----------
  function gauge(el, value) {
    el.replaceChildren();
    el.setAttribute("viewBox", "0 0 128 128");
    const defs = svg("defs", {}, el);
    const r = 52, c = 64, start = 0.75 * Math.PI, sweep = 1.5 * Math.PI;
    const arc = (from, to) => {
      const a0 = start + from * sweep, a1 = start + to * sweep;
      const large = a1 - a0 > Math.PI ? 1 : 0;
      return `M${c + r * Math.cos(a0)} ${c + r * Math.sin(a0)}A${r} ${r} 0 ${large} 1 ${c + r * Math.cos(a1)} ${c + r * Math.sin(a1)}`;
    };
    svg("path", { d: arc(0, 1), fill: "none", stroke: "rgba(255,255,255,.07)", "stroke-width": 10, "stroke-linecap": "round" }, el);
    const frac = Math.max(0.001, Math.min(1, value / 100));
    const color = value >= 70 ? "#ff3d6e" : value >= 40 ? "#ff7a3d" : value >= 15 ? "#ffc247" : "#2fd4b4";
    const fill = gradient(defs, [[0, "#2fd4b4"], [0.45, "#ffc247"], [1, color]], false);
    const p = svg("path", { d: arc(0, frac), fill: "none", stroke: fill, "stroke-width": 10, "stroke-linecap": "round" }, el);
    if (!reduced()) {
      const len = p.getTotalLength();
      p.style.strokeDasharray = len;
      p.style.strokeDashoffset = len;
      p.getBoundingClientRect();
      p.style.transition = "stroke-dashoffset 1.1s cubic-bezier(.2,.8,.2,1)";
      requestAnimationFrame(() => { p.style.strokeDashoffset = 0; });
    }
    svg("text", { x: c, y: c + 8, "text-anchor": "middle", class: "num" }, el).textContent = value;
    svg("text", { x: c, y: c + 26, "text-anchor": "middle", class: "cap" }, el).textContent = "OF 100";
    return color;
  }

  // ---------- threat clock ----------
  // A 24-hour radial histogram of failures with accepted logins on the
  // inner ring and a radar sweep that lights bars as it passes.
  function clock(el, failed, accepted, tip) {
    el.replaceChildren();
    el.setAttribute("viewBox", "0 0 400 400");
    const defs = svg("defs", {}, el);
    const c = 200, r0 = 84, rMax = 166;
    const max = Math.max(1, ...failed), amax = Math.max(1, ...accepted);
    const angle = h => (h / 24) * TAU - Math.PI / 2;

    const glow = svg("radialGradient", { id: "cg" + (++gid) }, defs);
    svg("stop", { offset: 0, "stop-color": "#ff5a36", "stop-opacity": 0.16 }, glow);
    svg("stop", { offset: 1, "stop-color": "#ff5a36", "stop-opacity": 0 }, glow);
    svg("circle", { cx: c, cy: c, r: rMax + 20, fill: `url(#${glow.id})` }, el);
    for (const rr of [r0 - 26, r0, (r0 + rMax) / 2, rMax]) svg("circle", { cx: c, cy: c, r: rr, fill: "none", stroke: "rgba(255,255,255,.06)", "stroke-dasharray": rr === r0 ? "0" : "2 5" }, el);
    for (let h = 0; h < 24; h += 6) {
      const a = angle(h);
      svg("line", { x1: c + (r0 - 30) * Math.cos(a), y1: c + (r0 - 30) * Math.sin(a), x2: c + (rMax + 8) * Math.cos(a), y2: c + (rMax + 8) * Math.sin(a), stroke: "rgba(255,255,255,.07)" }, el);
      svg("text", { x: c + (rMax + 22) * Math.cos(a), y: c + (rMax + 22) * Math.sin(a) + 4, "text-anchor": "middle", fill: "#7f889b", "font-size": 11, "font-weight": 600 }, el).textContent = String(h).padStart(2, "0");
    }

    const sweepG = svg("g", {}, el);
    const sg = svg("linearGradient", { id: "sw" + (++gid), x1: 0, y1: 0, x2: 1, y2: 0 }, defs);
    svg("stop", { offset: 0, "stop-color": "#ffbf4d", "stop-opacity": 0 }, sg);
    svg("stop", { offset: 1, "stop-color": "#ffbf4d", "stop-opacity": 0.22 }, sg);
    const wedge = 0.9;
    svg("path", {
      d: `M${c} ${c}L${c + rMax * Math.cos(-wedge)} ${c + rMax * Math.sin(-wedge)}A${rMax} ${rMax} 0 0 1 ${c + rMax} ${c}Z`,
      fill: `url(#${sg.id})`,
    }, sweepG);
    svg("line", { x1: c, y1: c, x2: c + rMax + 4, y2: c, stroke: "#ffbf4d", "stroke-width": 1.4, "stroke-opacity": 0.8 }, sweepG);

    const fg = gradient(defs, [[0, "#ff5a36"], [1, "#ffbf4d"]]);
    const bars = [];
    const span = (TAU / 24) * 0.78;
    failed.forEach((v, h) => {
      const a = angle(h + 0.5), len = 6 + (v / max) * (rMax - r0 - 6);
      const a0 = a - span / 2, a1 = a + span / 2, r1 = r0 + len;
      const d = `M${c + r0 * Math.cos(a0)} ${c + r0 * Math.sin(a0)}L${c + r1 * Math.cos(a0)} ${c + r1 * Math.sin(a0)}A${r1} ${r1} 0 0 1 ${c + r1 * Math.cos(a1)} ${c + r1 * Math.sin(a1)}L${c + r0 * Math.cos(a1)} ${c + r0 * Math.sin(a1)}A${r0} ${r0} 0 0 0 ${c + r0 * Math.cos(a0)} ${c + r0 * Math.sin(a0)}Z`;
      const p = svg("path", { d, fill: v ? fg : "rgba(255,255,255,.05)", opacity: 0.6, rx: 2 }, el);
      p.addEventListener("mousemove", ev => tip?.show(ev, `<b>${String(h).padStart(2, "0")}:00 to ${String(h + 1).padStart(2, "0")}:00</b><br>${v} failed &middot; ${accepted[h]} accepted`));
      p.addEventListener("mouseleave", () => tip?.hide());
      bars.push({ p, a });
    });
    accepted.forEach((v, h) => {
      if (!v) return;
      const a = angle(h + 0.5), rr = r0 - 14;
      svg("circle", { cx: c + rr * Math.cos(a), cy: c + rr * Math.sin(a), r: 2 + 4 * Math.sqrt(v / amax), fill: "#2fd4b4", opacity: 0.85 }, el);
    });

    const now = new Date(), nowA = angle(now.getHours() + now.getMinutes() / 60);
    svg("circle", { cx: c + (rMax + 6) * Math.cos(nowA), cy: c + (rMax + 6) * Math.sin(nowA), r: 4, fill: "#fff", stroke: "#ff5a36", "stroke-width": 2 }, el);

    const total = failed.reduce((a, b) => a + b, 0);
    svg("text", { x: c, y: c - 2, "text-anchor": "middle", fill: "#e9ecf3", "font-size": 30, "font-weight": 800, "letter-spacing": "-1" }, el).textContent = total.toLocaleString("en-US");
    svg("text", { x: c, y: c + 18, "text-anchor": "middle", fill: "#7f889b", "font-size": 10, "letter-spacing": "2.5" }, el).textContent = "FAILED LOGINS";

    const light = sweep => {
      sweepG.setAttribute("transform", `rotate(${(sweep * 180) / Math.PI} ${c} ${c})`);
      for (const b of bars) {
        const behind = (((sweep - b.a) % TAU) + TAU) % TAU;
        b.p.setAttribute("opacity", (0.5 + 0.5 * Math.max(0, 1 - behind / 1.6)).toFixed(3));
      }
    };
    if (reduced()) { light(nowA); return () => {}; }
    let raf = 0;
    const t0 = performance.now();
    const frame = t => { light(nowA + ((t - t0) / 7000) * TAU); raf = requestAnimationFrame(frame); };
    raf = requestAnimationFrame(frame);
    return () => cancelAnimationFrame(raf);
  }

  // ---------- burst strip ----------
  function burst(el, events, highlight) {
    el.replaceChildren();
    const w = el.clientWidth || 700, h = 90;
    el.setAttribute("viewBox", `0 0 ${w} ${h}`);
    if (!events.length) return;
    const lanes = { failed: 22, invalid_user: 40, preauth_close: 40, max_attempts: 22, accepted: 62, sudo: 78, sudo_fail: 78 };
    const colors = { failed: "#ff5a36", invalid_user: "#a78bff", preauth_close: "#7d8799", max_attempts: "#ff3d6e", accepted: "#2fd4b4", sudo: "#ffbf4d", sudo_fail: "#ff3d6e" };
    const times = events.map(e => +new Date(e.time));
    const t0 = Math.min(...times), t1 = Math.max(...times), span = Math.max(1, t1 - t0);
    for (const [label, y] of [["fail", 22], ["probe", 40], ["accept", 62], ["sudo", 78]]) {
      svg("line", { x1: 50, x2: w - 8, y1: y, y2: y, stroke: "rgba(255,255,255,.05)" }, el);
      svg("text", { x: 0, y: y + 3.5, fill: "#7f889b", "font-size": 10 }, el).textContent = label;
    }
    events.forEach((e, i) => {
      const x = 50 + ((times[i] - t0) / span) * (w - 66);
      const hot = highlight?.has(e.raw);
      svg("circle", { cx: x, cy: lanes[e.kind] ?? 40, r: hot ? 4.2 : 3, fill: colors[e.kind] ?? "#7d8799", opacity: hot ? 1 : 0.55, stroke: hot ? "#fff" : "none", "stroke-width": 1 }, el);
    });
  }

  // ---------- attack trail ----------
  // Sources on the left, accounts on the right, ribbons sized by volume
  // and particles flowing along them. Live events fire bright sparks.
  class Trail {
    constructor(canvas, { onHover, onSelect } = {}) {
      this.cv = canvas;
      this.ctx = canvas.getContext("2d");
      this.onHover = onHover;
      this.onSelect = onSelect;
      this.particles = [];
      this.sparks = [];
      this.hover = null;
      this.raf = 0;
      this.last = performance.now();
      this.ro = new ResizeObserver(() => this.resize());
      this.ro.observe(canvas);
      canvas.addEventListener("mousemove", e => this.move(e));
      canvas.addEventListener("mouseleave", () => { this.hover = null; this.onHover?.(null); this.paintIfStatic(); });
      canvas.addEventListener("click", () => this.hover && this.onSelect?.(this.hover));
    }

    setData(summary) {
      const links = summary.links || [];
      const srcTotals = new Map(), userTotals = new Map();
      for (const l of links) {
        srcTotals.set(l.source, (srcTotals.get(l.source) || 0) + l.failed + l.accepted);
        userTotals.set(l.user, (userTotals.get(l.user) || 0) + l.failed + l.accepted);
      }
      const sevBy = new Map((summary.sources || []).map(s => [s.addr, s.severity]));
      const top = (m, n) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);
      this.sources = top(srcTotals, 14).map(([id, total]) => ({ side: "L", id, total, sev: sevBy.get(id) || "" }));
      this.users = top(userTotals, 12).map(([id, total]) => ({ side: "R", id, total }));
      const sIdx = new Map(this.sources.map((n, i) => [n.id, i]));
      const uIdx = new Map(this.users.map((n, i) => [n.id, i]));
      this.links = links.filter(l => sIdx.has(l.source) && uIdx.has(l.user)).map(l => ({ ...l, s: this.sources[sIdx.get(l.source)], u: this.users[uIdx.get(l.user)] }));
      this.maxLink = Math.max(1, ...this.links.map(l => l.failed + l.accepted));
      this.maxNode = Math.max(1, ...this.sources.map(n => n.total), ...this.users.map(n => n.total));
      this.layout();
      if (reduced()) this.seedStatic();
      this.paintIfStatic();
    }

    resize() {
      const dpr = window.devicePixelRatio || 1;
      const r = this.cv.getBoundingClientRect();
      this.w = r.width; this.h = r.height;
      this.cv.width = Math.round(r.width * dpr);
      this.cv.height = Math.round(r.height * dpr);
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      this.layout();
      this.paintIfStatic();
    }

    layout() {
      if (!this.sources || !this.w) return;
      const top = 40, bottom = this.h - 30;
      const place = (nodes, x) => nodes.forEach((n, i) => {
        n.x = x;
        n.y = nodes.length === 1 ? (top + bottom) / 2 : top + (i / (nodes.length - 1)) * (bottom - top);
        n.r = 4 + 9 * Math.sqrt(n.total / this.maxNode);
      });
      place(this.sources, 190);
      place(this.users, this.w - 150);
    }

    point(l, t) {
      const x0 = l.s.x, y0 = l.s.y, x3 = l.u.x, y3 = l.u.y, mx = (x0 + x3) / 2;
      const it = 1 - t;
      return [
        it * it * it * x0 + 3 * it * it * t * mx + 3 * it * t * t * mx + t * t * t * x3,
        it * it * it * y0 + 3 * it * it * t * y0 + 3 * it * t * t * y3 + t * t * t * y3,
      ];
    }

    color(l) {
      if (l.accepted && l.failed) return [255, 191, 77];
      if (l.accepted) return [47, 212, 180];
      return [255, 90, 54];
    }

    seedStatic() {
      this.particles = [];
      for (const l of this.links) {
        const n = 1 + Math.round(5 * Math.sqrt((l.failed + l.accepted) / this.maxLink));
        for (let k = 0; k < n; k++) this.particles.push({ l, t: (k + 0.5) / n, v: 0 });
      }
    }

    spark(source, user, kind) {
      const l = this.links?.find(x => x.source === source && x.user === user);
      const s = this.sources?.find(n => n.id === source);
      if (s) s.flash = 1;
      const u = this.users?.find(n => n.id === user);
      if (u) u.flash = 1;
      if (l) this.sparks.push({ l, t: 0, v: 0.55, ok: kind === "accepted" });
    }

    start() {
      if (reduced()) { this.paint(); return; }
      const frame = now => {
        const dt = Math.min(0.05, (now - this.last) / 1000);
        this.last = now;
        this.step(dt);
        this.paint();
        this.raf = requestAnimationFrame(frame);
      };
      this.raf = requestAnimationFrame(frame);
    }

    stop() {
      cancelAnimationFrame(this.raf);
      this.ro.disconnect();
    }

    paintIfStatic() { if (reduced()) this.paint(); }

    step(dt) {
      for (const l of this.links || []) {
        const rate = 0.25 + 3.2 * Math.sqrt((l.failed + l.accepted) / this.maxLink);
        if (Math.random() < rate * dt) this.particles.push({ l, t: 0, v: 0.12 + Math.random() * 0.14 });
      }
      for (const p of this.particles) p.t += p.v * dt;
      for (const p of this.sparks) p.t += p.v * dt;
      this.particles = this.particles.filter(p => p.t < 1);
      this.sparks = this.sparks.filter(p => p.t < 1);
      for (const n of [...(this.sources || []), ...(this.users || [])]) if (n.flash) n.flash = Math.max(0, n.flash - dt * 1.2);
    }

    paint() {
      const g = this.ctx, w = this.w, h = this.h;
      if (!w) return;
      g.clearRect(0, 0, w, h);
      if (!this.links?.length) {
        g.fillStyle = "#7f889b";
        g.font = "14px system-ui";
        g.textAlign = "center";
        g.fillText("No source-to-account traffic yet", w / 2, h / 2);
        return;
      }
      g.font = "600 10.5px system-ui";
      g.fillStyle = "#7f889b";
      g.textAlign = "left";
      g.fillText("SOURCES", 24, 20);
      g.textAlign = "right";
      g.fillText("ACCOUNTS", w - 24, 20);

      const focus = this.hover;
      const lit = l => !focus || l.s === focus || l.u === focus;

      for (const l of this.links) {
        const [r, gg, b] = this.color(l);
        const width = 1 + 11 * Math.sqrt((l.failed + l.accepted) / this.maxLink);
        const mx = (l.s.x + l.u.x) / 2;
        const grad = g.createLinearGradient(l.s.x, 0, l.u.x, 0);
        const a = lit(l) ? 0.32 : 0.05;
        grad.addColorStop(0, `rgba(${r},${gg},${b},${a})`);
        grad.addColorStop(1, `rgba(${r},${gg},${b},${a * 0.45})`);
        g.strokeStyle = grad;
        g.lineWidth = width;
        g.lineCap = "round";
        g.beginPath();
        g.moveTo(l.s.x, l.s.y);
        g.bezierCurveTo(mx, l.s.y, mx, l.u.y, l.u.x, l.u.y);
        g.stroke();
      }

      g.globalCompositeOperation = "lighter";
      for (const p of this.particles) {
        if (!lit(p.l)) continue;
        const [x, y] = this.point(p.l, p.t);
        const [r, gg, b] = this.color(p.l);
        g.fillStyle = `rgba(${r},${gg},${b},${0.75 * Math.sin(Math.PI * p.t) + 0.2})`;
        g.beginPath();
        g.arc(x, y, 1.8, 0, TAU);
        g.fill();
      }
      for (const p of this.sparks) {
        const [x, y] = this.point(p.l, p.t);
        const rad = g.createRadialGradient(x, y, 0, x, y, 14);
        rad.addColorStop(0, p.ok ? "rgba(160,255,235,.95)" : "rgba(255,236,200,.95)");
        rad.addColorStop(1, "rgba(255,120,60,0)");
        g.fillStyle = rad;
        g.beginPath();
        g.arc(x, y, 14, 0, TAU);
        g.fill();
      }
      g.globalCompositeOperation = "source-over";

      const sevColor = { critical: "#ff3d6e", high: "#ff7a3d", medium: "#ffc247", low: "#5cb8ff" };
      const node = (n, color) => {
        const dim = focus && focus !== n && !this.links.some(l => (l.s === focus && l.u === n) || (l.u === focus && l.s === n));
        g.globalAlpha = dim ? 0.3 : 1;
        if (n.flash) {
          g.fillStyle = `rgba(255,191,77,${0.35 * n.flash})`;
          g.beginPath(); g.arc(n.x, n.y, n.r + 14 * n.flash, 0, TAU); g.fill();
        }
        g.shadowColor = color; g.shadowBlur = n === focus ? 22 : 12;
        g.fillStyle = "#0e1118";
        g.strokeStyle = color; g.lineWidth = 2;
        g.beginPath(); g.arc(n.x, n.y, n.r, 0, TAU); g.fill(); g.stroke();
        g.shadowBlur = 0;
        g.fillStyle = color;
        g.beginPath(); g.arc(n.x, n.y, Math.max(1.5, n.r * 0.4), 0, TAU); g.fill();
        g.font = n.side === "L" ? "12px Consolas, ui-monospace, monospace" : "600 12.5px system-ui";
        g.fillStyle = n === focus ? "#fff" : "#c9ceda";
        g.textAlign = n.side === "L" ? "right" : "left";
        g.textBaseline = "middle";
        g.fillText(n.id, n.side === "L" ? n.x - n.r - 10 : n.x + n.r + 10, n.y);
        g.font = "10.5px system-ui";
        g.fillStyle = "#7f889b";
        g.fillText(n.total.toLocaleString("en-US"), n.side === "L" ? n.x - n.r - 10 : n.x + n.r + 10, n.y + 14);
        if (n.side === "L" && n.sev) {
          g.fillStyle = sevColor[n.sev] || "#7d8799";
          g.beginPath(); g.arc(16, n.y, 3.5, 0, TAU); g.fill();
        }
        g.globalAlpha = 1;
        g.textBaseline = "alphabetic";
      };
      for (const n of this.sources) node(n, n.sev && sevColor[n.sev] ? sevColor[n.sev] : "#ff8a5b");
      for (const n of this.users) node(n, "#a78bff");
    }

    move(e) {
      const r = this.cv.getBoundingClientRect();
      const x = e.clientX - r.left, y = e.clientY - r.top;
      let best = null, bd = 26;
      for (const n of [...(this.sources || []), ...(this.users || [])]) {
        const d = Math.hypot(n.x - x, n.y - y);
        if (d < bd || (Math.abs(n.y - y) < 12 && (n.side === "L" ? x < n.x + 10 && x > n.x - 150 : x > n.x - 10 && x < n.x + 140))) { best = n; bd = d; }
      }
      if (best !== this.hover) {
        this.hover = best;
        this.cv.style.cursor = best ? "pointer" : "default";
        this.onHover?.(best);
        this.paintIfStatic();
      }
    }
  }

  return { sparkline, activity, gauge, clock, burst, Trail };
})();
