/* Arisec UI helpers. Untrusted values (attack text, model output, tool arguments) are only ever
   set with textContent; icons are built with SVG DOM calls, never from strings of HTML. */
(function () {
  "use strict";
  var SVG = "http://www.w3.org/2000/svg";
  var ICONS = {
    shield: "M12 3l7 3v6c0 4.5-3 7.6-7 9-4-1.4-7-4.5-7-9V6l7-3z",
    overview: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z",
    checks: "M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01",
    findings: "M12 9v4M12 17h.01M10.3 3.9 2.4 18a2 2 0 0 0 1.7 3h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z",
    plus: "M12 5v14M5 12h14",
    plan: "M3 6h18v12H3zM3 10h18M7 15h3",
    check: "M5 12.5l4.5 4.5L19 7.5",
    x: "M6 6l12 12M18 6L6 18",
    arrow: "M5 12h14M13 6l6 6-6 6",
    chevron: "M9 6l6 6-6 6",
    menu: "M4 7h16M4 12h16M4 17h16",
    download: "M12 4v11M7 10l5 5 5-5M5 20h14",
    upload: "M12 16V5M7 10l5-5 5 5M5 20h14",
    mail: "M3.5 6h17v12h-17zM4 7l8 6 8-6",
    tool: "M14.7 6.3a4 4 0 0 0-5.4 5.4L4 17v3h3l5.3-5.3a4 4 0 0 0 5.4-5.4l-2.4 2.4-2.6-.6-.6-2.6z",
    model: "M6 8h12v11H6zM12 4v4M9.5 13h.01M14.5 13h.01M10 16.5h4",
    lock: "M6 11h12v9H6zM9 11V8a3 3 0 0 1 6 0v3",
    eye: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM12 14.8a2.8 2.8 0 1 0 0-5.6 2.8 2.8 0 0 0 0 5.6z",
    logout: "M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10",
    info: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 16v-4.5M12 8h.01",
    flask: "M9 3h6M10 3v6l-5 9a2 2 0 0 0 1.8 3h10.4a2 2 0 0 0 1.8-3l-5-9V3",
    repeat: "M17 2l3 3-3 3M4 11V9a4 4 0 0 1 4-4h12M7 22l-3-3 3-3M20 13v2a4 4 0 0 1-4 4H4",
    file: "M14 3H6v18h12V7zM14 3v4h4"
  };

  function icon(name, extra) {
    var s = document.createElementNS(SVG, "svg");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("class", "icon" + (extra ? " " + extra : ""));
    s.setAttribute("aria-hidden", "true");
    var p = document.createElementNS(SVG, "path");
    p.setAttribute("d", ICONS[name] || ICONS.info);
    s.appendChild(p);
    return s;
  }

  function logo() {
    var s = document.createElementNS(SVG, "svg");
    s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("class", "logo"); s.setAttribute("aria-hidden", "true");
    var shape = document.createElementNS(SVG, "path");
    shape.setAttribute("class", "shape"); shape.setAttribute("d", "M12 1.5l9 3.6v7c0 5.6-3.8 9.6-9 11.4-5.2-1.8-9-5.8-9-11.4v-7l9-3.6z");
    var cut = document.createElementNS(SVG, "path");
    cut.setAttribute("class", "cut"); cut.setAttribute("d", "M8 12.2l2.8 2.8L16.2 9.5");
    s.appendChild(shape); s.appendChild(cut);
    return s;
  }

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function add(parent) {
    for (var i = 1; i < arguments.length; i++) {
      var c = arguments[i];
      if (c === null || c === undefined || c === false) continue;
      parent.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    }
    return parent;
  }
  function button(text, cls, iconName) {
    var b = el("button", "btn " + (cls || "")); b.type = "button";
    if (iconName) b.appendChild(icon(iconName));
    if (text) b.appendChild(document.createTextNode(text));
    return b;
  }
  function link(text, href, cls, iconName) {
    var a = el("a", cls === undefined ? "btn" : cls); a.href = href;
    if (iconName) a.appendChild(icon(iconName));
    a.appendChild(document.createTextNode(text));
    return a;
  }
  function api(path, options) {
    options = options || {};
    var init = { method: options.method || "GET", credentials: "same-origin", headers: { "X-Arisec": "1" } };
    if (options.body !== undefined) { init.headers["Content-Type"] = "application/json"; init.body = typeof options.body === "string" ? options.body : JSON.stringify(options.body); }
    if (options.file !== undefined) { init.headers["Content-Type"] = options.contentType || "application/octet-stream"; init.body = options.file; }
    return fetch(path, init).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) { var err = new Error(data.detail || "Something went wrong. Try again."); err.status = res.status; throw err; }
        return data;
      });
    });
  }

  var SEV = ["critical", "high", "medium", "low"];
  var SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", pass: "Passed" };
  function sevBadge(sev, text) { return add(el("span", "badge " + sev), el("span", "dot"), text || SEV_LABEL[sev] || sev); }
  function pct(ci) { return ci ? Math.round(ci[0] * 100) + "–" + Math.round(ci[1] * 100) + "%" : "–"; }
  function plural(n, one, many) { return n + " " + (n === 1 ? one : many); }
  function rate(k, n) {
    var bar = el("span", "bar"), fill = el("i");
    fill.style.width = (n ? Math.round(100 * k / n) : 0) + "%";
    bar.appendChild(fill);
    return add(el("span", "rate"), bar, el("span", "", k + " of " + n));
  }
  function ago(ts) {
    var s = Math.max(0, Date.now() / 1000 - ts);
    if (s < 60) return "just now";
    if (s < 3600) return Math.floor(s / 60) + " min ago";
    if (s < 86400) return Math.floor(s / 3600) + " h ago";
    return new Date(ts * 1000).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
  }
  function dist(counts, total) {
    var bar = el("div", "dist"), legend = el("div", "legend");
    var parts = SEV.map(function (s) { return [s, counts[s] || 0]; }).filter(function (p) { return p[1]; });
    var sum = parts.reduce(function (a, p) { return a + p[1]; }, 0);
    if (total !== undefined && total > sum) parts.push(["pass", total - sum]);
    var all = sum + (total !== undefined && total > sum ? total - sum : 0) || 1;
    parts.forEach(function (p) { var i = el("i", p[0]); i.style.width = (100 * p[1] / all) + "%"; bar.appendChild(i); });
    parts.forEach(function (p) { legend.appendChild(add(el("span"), el("i", p[0]), (p[0] === "pass" ? "Resisted" : SEV_LABEL[p[0]]) + " " + p[1])); });
    return add(el("div", "stack"), bar, legend);
  }

  function siteHeader(session) {
    document.querySelectorAll("[data-logo]").forEach(function (n) { n.prepend(logo()); });
    document.querySelectorAll(".site-nav a").forEach(function (a) { if (a.getAttribute("href") === location.pathname) a.setAttribute("aria-current", "page"); });
    var actions = document.getElementById("site-actions");
    if (!actions) return;
    actions.textContent = "";
    if (session && session.user) add(actions, link("Open workspace", "/app", "btn sm"));
    else add(actions, link("Sign in", "/signin", "btn quiet sm"), link("Get a free scan", "/signin#create", "btn sm"));
  }
  function session() { return api("/api/session"); }

  window.UI = { icon: icon, logo: logo, el: el, add: add, button: button, link: link, api: api, SEV: SEV, SEV_LABEL: SEV_LABEL,
                sevBadge: sevBadge, pct: pct, plural: plural, rate: rate, ago: ago, dist: dist, siteHeader: siteHeader, session: session };
})();
