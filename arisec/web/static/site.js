/* Public pages: landing, example, pricing, sign in. */
(function () {
  "use strict";
  var U = window.UI, el = U.el, add = U.add, icon = U.icon;
  document.querySelectorAll("[data-icon]").forEach(function (n) { n.prepend(icon(n.dataset.icon)); });

  function pricing(container, tiers, plan) {
    if (!container) return;
    container.textContent = "";
    tiers.forEach(function (t) {
      var list = el("ul", "check-list");
      t.includes.forEach(function (i) { list.appendChild(add(el("li"), icon("check"), i)); });
      var cta = t.id === "agent" ? U.link("Talk to us about Agent", "/plans", "btn lg") : U.link(plan ? "Open workspace" : "Start for free", plan ? "/app" : "/signin#create", "btn secondary lg");
      container.appendChild(add(el("div", "panel price-card" + (t.id === "agent" ? " featured" : "")),
        add(el("div", "between"), add(el("div", "row"), el("h2", "", t.label), el("span", "badge tier" + (t.id === "agent" ? " agent" : ""), t.id === "agent" ? "Tier 2" : "Tier 1")),
          plan === t.id ? U.sevBadge("pass", "Your plan") : null),
        el("p", "muted", t.tagline), list,
        el("p", "limits", "Up to " + t.max_trials + " runs per technique · " + t.checks_per_day + " checks a day" + (t.max_adaptive_rounds ? " · adaptive rewriting" : "")),
        cta));
    });
  }

  U.session().then(function (s) {
    U.siteHeader(s);
    pricing(document.getElementById("tiers"), s.tiers, s.user && s.user.plan);
    if (document.getElementById("auth-form") && s.user) location.replace("/app");
  });

  /* landing: live preview from the real example check */
  var preview = document.getElementById("preview");
  if (preview) {
    U.api("/api/example").then(function (d) {
      var v = d.vulnerabilities, pill = document.getElementById("hero-pill");
      if (v.successful_runs) { pill.lastChild.textContent = v.successful_runs + " of " + v.attack_runs + " attacks got a customer record out of a support agent"; }
      window.ArisecReport.mount(preview, d, { tier: "agent", tab: "findings", upgrade: { label: "See pricing", href: "/plans" } });
    }).catch(function () { preview.textContent = ""; preview.appendChild(el("p", "muted", "The example check is not available on this installation.")); });
  }

  /* example page: same report, switchable plan */
  var report = document.getElementById("report");
  if (report && !preview) {
    var tier = "report", data = null, mounted = null, buttons = { report: document.getElementById("view-report"), agent: document.getElementById("view-agent") };
    function draw() {
      Object.keys(buttons).forEach(function (k) { buttons[k].setAttribute("aria-pressed", String(k === tier)); });
      if (!data) return;
      mounted = window.ArisecReport.mount(report, data, { tier: tier, suiteUrl: "/api/example/suite", tab: tier === "agent" ? "agent" : "findings",
        upgrade: { label: "Switch to the Agent view", href: "#agent" } });
      var up = report.querySelector(".locked-panel a.btn");
      if (up) up.addEventListener("click", function (e) { e.preventDefault(); tier = "agent"; draw(); });
    }
    Object.keys(buttons).forEach(function (k) { buttons[k].addEventListener("click", function () { tier = k; draw(); }); });
    (function load() {
      U.api("/api/example").then(function (d) { data = d; draw(); if (d.result.complete === false) setTimeout(load, 60000); })
        .catch(function () { report.textContent = ""; report.appendChild(add(el("div", "callout"), icon("info"), el("p", "", "The example report is not available on this installation."))); });
    })();
  }

  /* sign in / create account */
  var form = document.getElementById("auth-form");
  if (form) {
    var mode = "login", $ = function (id) { return document.getElementById(id); };
    function setMode(m) {
      mode = m;
      $("mode-login").setAttribute("aria-pressed", String(m === "login")); $("mode-signup").setAttribute("aria-pressed", String(m === "signup"));
      $("auth-title").textContent = m === "login" ? "Sign in to Arisec" : "Create your account";
      $("auth-sub").textContent = m === "login" ? "Welcome back." : "Start on the Report plan. No card needed.";
      $("auth-submit").textContent = m === "login" ? "Sign in" : "Create account";
      $("password").setAttribute("autocomplete", m === "login" ? "current-password" : "new-password");
      $("pw-hint").hidden = m === "login"; $("auth-error").textContent = "";
    }
    $("mode-login").addEventListener("click", function () { setMode("login"); });
    $("mode-signup").addEventListener("click", function () { setMode("signup"); });
    if (location.hash === "#create") setMode("signup");
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      var b = $("auth-submit"); b.disabled = true; $("auth-error").textContent = "";
      U.api(mode === "login" ? "/api/auth/login" : "/api/auth/signup", { method: "POST", body: { email: $("email").value, password: $("password").value } })
        .then(function () { $("password").value = ""; location.href = "/app"; })
        .catch(function (err) { $("auth-error").textContent = err.message; })
        .then(function () { b.disabled = false; });
    });
  }
})();
