/* Public pages: the landing story, example report, plans and sign in. */
(function () {
  "use strict";
  var U = window.UI, el = U.el, add = U.add, icon = U.icon;
  document.querySelectorAll("[data-icon]").forEach(function (n) { n.prepend(icon(n.dataset.icon)); n.removeAttribute("data-icon"); });

  var PRICE = { free: ["Free", "your first scan"], report: ["Contact us", "set up after a short call"], agent: ["Contact us", "set up after a short call"] };
  function upgradeLink(t, contact) {
    var text = t.id === "agent" ? "Email us about Agent" : "Email us about Report";
    if (!contact) return U.link(t.id === "agent" ? "Talk to us about Agent" : "Talk to us about Report", "/plans", "btn secondary lg");
    return U.link(text, "mailto:" + contact + "?subject=" + encodeURIComponent("Arisec " + t.label + " plan"), "btn secondary lg");
  }
  function pricing(container, tiers, user, contact) {
    if (!container) return;
    container.textContent = "";
    tiers.forEach(function (t) {
      var list = el("ul", "check-list");
      t.includes.forEach(function (i) { list.appendChild(add(el("li"), icon("check"), i)); });
      var cta;
      if (t.id === "free") cta = user ? U.link(user.free_scan_used ? "Free scan used" : "Run your free scan", "/app#/new", user.free_scan_used ? "btn secondary lg" : "btn lg")
                                       : U.link("Get your free scan", "/signin#create", "btn lg");
      else cta = upgradeLink(t, contact);
      var price = add(el("div", "price"), PRICE[t.id][0], el("small", "", " · " + PRICE[t.id][1]));
      var limits = t.checks_total ? "One scan · one attack technique of your choice" :
        "Up to " + t.max_trials + " runs per technique · " + t.checks_per_day + " scans a day" + (t.max_adaptive_rounds ? " · adaptive attacks" : "");
      container.appendChild(add(el("div", "panel price-card" + (t.id === "free" ? " featured" : "")),
        add(el("div", "between"), el("h2", "", t.label), t.id === "free" ? el("span", "badge pass", "Start here") : t.id === "agent" ? el("span", "badge tier agent", "Fix agent") : null,
          user && user.plan === t.id && t.id !== "free" ? U.sevBadge("pass", "Your plan") : null),
        price, el("p", "muted", t.tagline), list, el("p", "limits", limits), cta));
    });
  }

  U.session().then(function (s) {
    U.siteHeader(s);
    if (s.user) {
      var actions = document.getElementById("site-actions");
      if (actions) { actions.textContent = ""; actions.appendChild(U.link("Open workspace", "/app", "btn sm")); }
    }
    pricing(document.getElementById("tiers"), s.tiers, s.user, s.contact_email);
    if (document.getElementById("auth-form") && s.user) (verifying || Promise.resolve(true)).then(function (ok) { if (ok) location.replace("/app"); });
  });

  /* risk chapter: switch between example scenarios */
  var scenarioButtons = [].slice.call(document.querySelectorAll("[data-scenario]"));
  scenarioButtons.forEach(function (b) {
    b.addEventListener("click", function () {
      scenarioButtons.forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); });
      document.querySelectorAll(".scenario").forEach(function (p) { p.hidden = p.id !== "scenario-" + b.dataset.scenario; });
    });
  });

  /* chapter navigation highlights the section in view */
  var chapterLinks = [].slice.call(document.querySelectorAll(".chapters a"));
  if (chapterLinks.length && "IntersectionObserver" in window) {
    var byId = {};
    chapterLinks.forEach(function (a) { byId[a.getAttribute("href").slice(1)] = a; });
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (!e.isIntersecting) return;
        chapterLinks.forEach(function (a) { a.removeAttribute("aria-current"); });
        if (byId[e.target.id]) byId[e.target.id].setAttribute("aria-current", "true");
      });
    }, { rootMargin: "-45% 0px -50% 0px" });
    Object.keys(byId).forEach(function (id) { var s = document.getElementById(id); if (s) io.observe(s); });
  }

  /* landing: chapter 3 report preview and chapter 4 before/after, from the real example check */
  var preview = document.getElementById("preview");
  if (preview) {
    U.api("/api/example").then(function (d) {
      window.ArisecReport.mount(preview, d, { tier: "report", tab: "findings", upgrade: { label: "See what the Agent adds", href: "#fix" } });
      var r = d.result, base = r.arms[0].summary, rec = r.arms.filter(function (a) { return a.id === r.recommendation; })[0];
      var hits = function (s) { return s.attack_hits != null ? s.attack_hits : s.verified_breaches; };
      document.getElementById("ba-before").textContent = hits(base) + " of " + base.attack_runs;
      if (rec) {
        var m = rec.summary;
        document.getElementById("ba-after").textContent = hits(m) + " of " + m.attack_runs;
        document.getElementById("ba-sub").textContent = "of the attacks that worked still worked · normal requests " + m.benign_completed + " of " + m.benign_judged + " still handled";
        var others = r.arms.filter(function (a) { return a.gate && a.gate.status === "failed"; });
        if (others.length) {
          var weak = others.filter(function (a) { return a.id === "prompt-hardening"; })[0];
          document.getElementById("ba-note").textContent = "Recommended: " + rec.title.toLowerCase() + "." +
            (weak ? " Just telling the AI to be careful was not enough: " + weak.summary.verified_breaches + " of " + weak.summary.attack_runs + " attacks still got through." : "") +
            " Tested on a small model with fake data.";
        }
      } else if (r.complete === false) {
        document.getElementById("ba-after").textContent = "…";
        document.getElementById("ba-sub").textContent = "the fix agent is still testing fixes";
      }
    }).catch(function () { preview.textContent = ""; preview.appendChild(el("p", "muted", "The example report is not available right now.")); });
  }

  /* example page: same report with a plan switch */
  var report = document.getElementById("report");
  if (report && !preview) {
    var tier = "report", data = null, buttons = { report: document.getElementById("view-report"), agent: document.getElementById("view-agent") };
    function draw() {
      Object.keys(buttons).forEach(function (k) { buttons[k].setAttribute("aria-pressed", String(k === tier)); });
      if (!data) return;
      window.ArisecReport.mount(report, data, { tier: tier, suiteUrl: "/api/example/suite", tab: tier === "agent" ? "agent" : "findings",
        fixPack: { url: "/api/example/fix-pack", zipUrl: "/api/example/fix-pack.zip", readOnly: true },
        upgrade: { label: "Show the Agent view", href: "#agent" } });
      var up = report.querySelector(".locked-panel a.btn");
      if (up) up.addEventListener("click", function (e) { e.preventDefault(); tier = "agent"; draw(); });
    }
    Object.keys(buttons).forEach(function (k) { buttons[k].addEventListener("click", function () { tier = k; draw(); }); });
    U.api("/api/example").then(function (d) { data = d; draw(); })
      .catch(function () { report.textContent = ""; report.appendChild(add(el("div", "callout"), icon("info"), el("p", "", "The example report is not available right now."))); });
  }

  /* sign in / create account */
  var form = document.getElementById("auth-form"), verifying = null;
  if (form) {
    var mode = "login", $ = function (id) { return document.getElementById(id); };
    function setMode(m) {
      mode = m;
      $("mode-login").setAttribute("aria-pressed", String(m === "login")); $("mode-signup").setAttribute("aria-pressed", String(m === "signup"));
      $("auth-title").textContent = m === "login" ? "Sign in to Arisec" : "Get your free scan";
      $("auth-sub").textContent = m === "login" ? "Welcome back." : "Create an account to run your free scan. No card needed.";
      $("signup-terms").hidden = m === "login";
      $("auth-submit").textContent = m === "login" ? "Sign in" : "Create account";
      $("password").setAttribute("autocomplete", m === "login" ? "current-password" : "new-password");
      $("pw-hint").hidden = m === "login"; $("signup-perks").hidden = m === "login"; $("auth-error").textContent = "";
    }
    $("mode-login").addEventListener("click", function () { setMode("login"); });
    $("mode-signup").addEventListener("click", function () { setMode("signup"); });
    if (location.hash === "#create") setMode("signup");
    /* confirmation link from the sign-up email: the token is in the fragment, so it never reached a server log */
    if (location.hash.indexOf("#verify=") === 0) {
      var token = location.hash.slice(8);
      history.replaceState(null, "", location.pathname);
      $("auth-title").textContent = "Confirming your email…";
      verifying = U.api("/api/auth/verify", { method: "POST", body: { token: token } }).then(function () {
        $("auth-title").textContent = "Email confirmed";
        $("auth-sub").textContent = "You can now scan your own AI. Sign in to continue.";
        return true;
      }, function (err) {
        $("auth-title").textContent = "Sign in to Arisec";
        $("auth-error").textContent = err.message;
        return false;
      });
    }
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      if (mode === "signup" && !$("accept-terms").checked) { $("auth-error").textContent = "Agree to the terms of use to create an account."; return; }
      var b = $("auth-submit"); b.disabled = true; $("auth-error").textContent = "";
      var body = { email: $("email").value, password: $("password").value };
      if (mode === "signup") body.accept_terms = true;
      U.api(mode === "login" ? "/api/auth/login" : "/api/auth/signup", { method: "POST", body: body })
        .then(function () { $("password").value = ""; location.href = mode === "signup" ? "/app#/new" : "/app"; })
        .catch(function (err) { $("auth-error").textContent = err.message; })
        .then(function () { b.disabled = false; });
    });
  }
})();
