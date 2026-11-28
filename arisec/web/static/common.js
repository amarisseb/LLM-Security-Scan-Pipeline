/* Shared helpers. Everything that comes from the server or a trace is untrusted
   text and is only ever assigned with textContent. */
(function () {
  "use strict";
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function add(parent) {
    for (var i = 1; i < arguments.length; i++) if (arguments[i]) parent.appendChild(arguments[i]);
    return parent;
  }
  function api(path, options) {
    options = options || {};
    var init = { method: options.method || "GET", credentials: "same-origin", headers: { "X-Arisec": "1" } };
    if (options.body !== undefined) { init.headers["Content-Type"] = "application/json"; init.body = JSON.stringify(options.body); }
    return fetch(path, init).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) { var err = new Error(data.detail || "Something went wrong. Try again."); err.status = res.status; throw err; }
        return data;
      });
    });
  }
  function pct(ci) { return ci ? Math.round(ci[0] * 100) + "–" + Math.round(ci[1] * 100) + "%" : "n/a"; }
  function plural(n, one, many) { return n + " " + (n === 1 ? one : many); }

  /* Fill the top bar's account area and mark the current nav link. */
  function header(session) {
    var path = location.pathname;
    document.querySelectorAll(".nav a").forEach(function (a) {
      if (a.getAttribute("href") === path) a.setAttribute("aria-current", "page");
    });
    var who = document.getElementById("who");
    if (!who) return;
    who.textContent = "";
    if (session && session.user) {
      add(who, el("span", "tier-tag " + session.user.plan, session.user.plan),
        el("span", "", session.user.email));
      var out = el("button", "btn secondary small", "Sign out");
      out.type = "button";
      out.addEventListener("click", function () {
        api("/api/auth/logout", { method: "POST" }).then(function () { location.href = "/"; });
      });
      who.appendChild(out);
    } else {
      var a = el("a", "btn small", "Sign in"); a.href = "/signin";
      who.appendChild(a);
    }
  }
  window.Arisec = { el: el, add: add, api: api, pct: pct, plural: plural, header: header,
    session: function () { return api("/api/session").then(function (s) { header(s); return s; }); } };
})();

/* Tier comparison cards, shared by the landing and plans pages. */
window.Arisec.tierCards = function (container, tiers, currentPlan) {
  var el = window.Arisec.el, add = window.Arisec.add;
  container.textContent = "";
  tiers.forEach(function (t) {
    var card = el("div", "card tier-card" + (t.id === "agent" ? " featured" : ""));
    add(card, add(el("div", "row"), el("span", "tier-tag " + t.id, t.id === "agent" ? "Tier 2" : "Tier 1"),
      currentPlan === t.id ? el("span", "chip accent", "Your plan") : null),
      el("h3", "", t.label), el("p", "muted", t.tagline));
    var ul = el("ul"); t.includes.forEach(function (i) { ul.appendChild(el("li", "", i)); }); card.appendChild(ul);
    card.appendChild(el("p", "muted", "Up to " + t.max_trials + " runs per technique · " + t.checks_per_day + " checks a day" +
      (t.max_adaptive_rounds ? " · " + t.max_adaptive_rounds + " adaptive rounds" : "")));
    var cta = el("a", t.id === "agent" ? "btn" : "btn secondary", t.id === "agent" ? "Ask for Agent access" : "Start with a report");
    cta.href = t.id === "agent" ? "/plans#agent" : "/app";
    card.appendChild(add(el("div", "row"), cta));
    container.appendChild(card);
  });
};
