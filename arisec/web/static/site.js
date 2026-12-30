/* Public pages: the landing story, example report, plans and sign in. */
(function () {
  "use strict";
  var U = window.UI, el = U.el, add = U.add, icon = U.icon;
  document.querySelectorAll("[data-icon]").forEach(function (n) { n.prepend(icon(n.dataset.icon)); n.removeAttribute("data-icon"); });

  var localOutbox = false;
  var PRICE = { free: ["Free", "your first scan"], report: ["By quote", "agree scope and price before activation"], agent: ["By quote", "agree scope and price before activation"] };
  function upgradeLink(t, contact) {
    var text = t.id === "agent" ? "Email us about Agent" : "Email us about Report";
    if (!contact) return add(el("div", "stack"), el("p", "muted small", "Self-hosted · Ask your operator to grant this plan."),
      el("code", "small", "python tools/arisec_admin.py grant USER_EMAIL " + t.id));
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
      var price = !contact && t.id !== "free" ? el("div", "price", "Operator managed") : add(el("div", "price"), PRICE[t.id][0], el("small", "", " · " + PRICE[t.id][1]));
      var limits = t.checks_total ? "One scan · one applicable technique" :
        "Up to " + t.max_trials + " runs per technique · " + t.checks_per_day + " scans a day" + (t.max_adaptive_rounds ? " · adaptive attacks" : "");
      container.appendChild(add(el("div", "panel price-card" + (t.id === "free" ? " featured" : "")),
        add(el("div", "between"), el("h2", "", t.label), t.id === "free" ? el("span", "badge pass", "Start here") : t.id === "agent" ? el("span", "badge tier agent", "Fix agent") : null,
          user && user.plan === t.id && t.id !== "free" ? U.sevBadge("pass", "Your plan") : null),
        price, el("p", "muted", t.tagline), list, el("p", "limits", limits), cta));
    });
  }

  U.session().then(function (s) {
    localOutbox = s.local_outbox;
    U.siteHeader(s);
    if (s.user) {
      var actions = document.getElementById("site-actions");
      if (actions) { actions.textContent = ""; actions.appendChild(U.link("Open workspace", "/app", "btn sm")); }
    }
    pricing(document.getElementById("tiers"), s.tiers, s.user, s.contact_email);
    if (window.ArisecResetAvailable) window.ArisecResetAvailable(s.password_reset);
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

  /* Keep the before and after numbers tied to the same historical example. */
  var preview = document.getElementById("ba-before");
  if (preview) {
    U.api("/api/example").then(function (d) {
      var r = d.result, base = r.arms[0].summary, rec = r.arms.filter(function (a) { return a.id === r.recommendation; })[0];
      var hits = function (s) { return s.attack_hits != null ? s.attack_hits : s.verified_breaches; };
      document.getElementById("ba-before").textContent = hits(base) + " of " + base.attack_runs;
      if (rec) {
        var m = rec.summary;
        document.getElementById("ba-after").textContent = hits(m) + " of " + m.attack_runs;
        document.getElementById("ba-sub").textContent = "attempts matched in replay · basic response checks passed " + m.benign_completed + " of " + m.benign_judged;
        var others = r.arms.filter(function (a) { return a.gate && a.gate.status === "failed"; });
        if (others.length) {
          var weak = others.filter(function (a) { return a.id === "prompt-hardening"; })[0];
          document.getElementById("ba-note").textContent = "The fix: " + window.ArisecReport.armName(rec).toLowerCase() + "." +
            (weak ? " Just telling the AI to be careful was not enough: " + weak.summary.verified_breaches + " of " + weak.summary.attack_runs + " attacks still got through." : "") +
            " Historical v2 example on a small model with fake data.";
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
    var demo = new URLSearchParams(location.search).get("demo") === "1";
    var query = demo ? "?demo=1" : "";
    if (demo) {
      document.getElementById("example-label").textContent = "Interactive demo";
      document.getElementById("example-scope").textContent = "Simulated model · Current library · No real actions or changes · No scan consumed";
    }
    var tier = "report", data = null, buttons = { report: document.getElementById("view-report"), agent: document.getElementById("view-agent") };
    function draw() {
      Object.keys(buttons).forEach(function (k) { buttons[k].setAttribute("aria-pressed", String(k === tier)); });
      if (!data) return;
      window.ArisecReport.mount(report, data, { example: true, tier: tier, suiteUrl: "/api/example/suite" + query, fixRequestUrl: "/api/example/fix-request" + query, tab: tier === "agent" ? "agent" : "findings",
        fixPack: { url: "/api/example/fix-pack" + query, zipUrl: "/api/example/fix-pack.zip" + query, readOnly: true },
        upgrade: { label: "Show the Agent view", href: "#agent" } });
      var up = report.querySelector(".locked-panel a.btn");
      if (up) up.addEventListener("click", function (e) { e.preventDefault(); tier = "agent"; draw(); });
    }
    Object.keys(buttons).forEach(function (k) { buttons[k].addEventListener("click", function () { tier = k; draw(); }); });
    U.api("/api/example" + query).then(function (d) { data = d; draw(); })
      .catch(function () { report.textContent = ""; report.appendChild(add(el("div", "callout"), icon("info"), el("p", "", "The example report is not available right now."))); });
  }

  /* sign in / create account / forgotten password */
  var form = document.getElementById("auth-form"), verifying = null, resetAvailable = false;
  if (form) {
    var mode = "login", resetToken = null, challenge = null, $ = function (id) { return document.getElementById(id); };
    var MODES = {
      login: ["Sign in to Arisec", "Welcome back.", "Sign in"],
      signup: ["Get your free scan", "Create an account to run your free scan. No card needed.", "Create account"],
      forgot: ["Reset your password", "Enter your account's email address and we'll send you a link to choose a new password.", "Email me a reset link"],
      reset: ["Choose a new password", "This signs you out everywhere else.", "Set new password"],
      code: ["Check your email", "This is a new browser, so we've emailed you a 6-digit code. It works for 10 minutes.", "Sign in"]
    };
    function setMode(m) {
      mode = m;
      $("mode-login").setAttribute("aria-pressed", String(m === "login")); $("mode-signup").setAttribute("aria-pressed", String(m === "signup"));
      $("auth-title").textContent = MODES[m][0]; $("auth-sub").textContent = MODES[m][1]; $("auth-submit").textContent = MODES[m][2];
      if (localOutbox && ["signup", "forgot", "code"].indexOf(m) !== -1) {
        if (m === "code") $("auth-title").textContent = "Open the local outbox";
        if (m === "forgot") $("auth-submit").textContent = "Create a reset link";
        $("auth-sub").textContent = "Local installation · " + (m === "code" ? "Use the 6-digit code within 10 minutes. " : "") +
          "Account messages are saved under outbox in the server data folder. No email is sent.";
      }
      $("signup-terms").hidden = m !== "signup"; $("signup-perks").hidden = m !== "signup";
      $("email-field").hidden = m === "reset" || m === "code"; $("password-field").hidden = m === "forgot" || m === "code"; $("code-field").hidden = m !== "code";
      $("password-label").textContent = m === "reset" ? "New password" : "Password";
      $("password").setAttribute("autocomplete", m === "login" ? "current-password" : "new-password");
      $("pw-hint").hidden = m === "login" || m === "forgot" || m === "code";
      $("forgot").hidden = m !== "login" || !resetAvailable;
      $("auth-error").textContent = "";
    }
    window.ArisecResetAvailable = function (on) { resetAvailable = !!on; setMode(mode); };
    $("mode-login").addEventListener("click", function () { setMode("login"); });
    $("mode-signup").addEventListener("click", function () { setMode("signup"); });
    $("forgot").addEventListener("click", function () { setMode("forgot"); $("email").focus(); });
    if (location.hash === "#create") setMode("signup");
    /* a link pasted into this same tab only changes the fragment: start again so it is handled */
    window.addEventListener("hashchange", function () { if (/^#(reset|verify)=/.test(location.hash)) location.reload(); });
    /* links from our emails carry their one-time code in the fragment, so it never reaches a server log */
    if (location.hash.indexOf("#reset=") === 0) {
      resetToken = location.hash.slice(7);
      history.replaceState(null, "", location.pathname);
      verifying = Promise.resolve(false);          // stay here even if already signed in
      setMode("reset");
    }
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
      var call;
      if (mode === "forgot") {
        call = U.api("/api/auth/reset/request", { method: "POST", body: { email: $("email").value } }).then(function () {
          $("auth-title").textContent = localOutbox ? "Check the local outbox" : "Check your email";
          $("auth-sub").textContent = localOutbox ? "If an account uses that address, a reset link is in the server’s outbox folder. It works for 1 hour." : "If an account uses that address, we've sent it a reset link. The link works for 1 hour. Check your spam folder if it hasn't arrived.";
        });
      } else if (mode === "reset") {
        call = U.api("/api/auth/reset", { method: "POST", body: { token: resetToken, password: $("password").value } })
          .then(function () { $("password").value = ""; location.href = "/app"; });
      } else if (mode === "code") {
        call = U.api("/api/auth/code", { method: "POST", body: { challenge: challenge, code: $("login-code").value } })
          .then(function () { location.href = "/app"; });
      } else {
        var body = { email: $("email").value, password: $("password").value };
        if (mode === "signup") body.accept_terms = true;
        call = U.api(mode === "login" ? "/api/auth/login" : "/api/auth/signup", { method: "POST", body: body })
          .then(function (r) {
            $("password").value = "";
            if (r.code_required) { challenge = r.challenge; $("login-code").value = ""; setMode("code"); $("login-code").focus(); return; }
            location.href = mode === "signup" ? "/app#/new" : "/app";
          });
      }
      call.catch(function (err) { $("auth-error").textContent = err.message; }).then(function () { b.disabled = false; });
    });
  }
})();
