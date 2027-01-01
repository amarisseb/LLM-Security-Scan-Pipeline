/* Arisec workspace. Routes: #/overview, #/findings, #/checks, #/check/<id>, #/new, #/plan.
   The API key field is cleared as soon as a check is submitted; nothing sensitive is kept in the browser. */
(function () {
  "use strict";
  var U = window.UI, el = U.el, add = U.add, icon = U.icon;
  var view = document.getElementById("view"), crumbs = document.getElementById("crumbs");
  var session = null, timer = null, rerun = null, comparison = null;

  /* ---------- shell ---------- */
  function shell() {
    var side = document.getElementById("sidebar"), menu = document.getElementById("menu");
    menu.prepend(icon("menu"));
    menu.addEventListener("click", function () { var o = side.classList.toggle("open"); menu.setAttribute("aria-expanded", String(o)); });
    side.addEventListener("click", function (e) { if (e.target.closest("a")) { side.classList.remove("open"); menu.setAttribute("aria-expanded", "false"); } });
    var u = session.user, acct = document.getElementById("account");
    acct.textContent = "";
    var out = U.button("", "quiet sm", "logout"); out.setAttribute("aria-label", "Sign out"); out.title = "Sign out";
    out.addEventListener("click", function () { U.api("/api/auth/logout", { method: "POST" }).then(function () { location.href = "/"; }); });
    add(acct, el("span", "avatar", u.email.charAt(0)), add(el("span", "who"), el("b", "", u.email), el("span", "faint", { free: "Free", report: "Report", agent: "Agent" }[u.plan] + " plan")), out);
    if (session.verification_required && !u.email_verified) verifyBanner(u);
    planCard();
  }
  function planCard() {
    var u = session.user, plan = document.getElementById("plan-card");
    plan.textContent = "";
    if (u.plan === "free") {
      add(plan, add(el("div", "row"), el("strong", "", "Free plan"), u.free_scan_used ? el("span", "badge", "Scan used") : U.sevBadge("pass", "1 scan left")),
        el("span", "muted", u.free_scan_used ? "Open a report to check updated code. Demos remain available." : "Choose one applicable technique and try it three ways."),
        u.free_scan_used ? U.link("See plans", "#/plan", "btn secondary sm") : U.link("Run free scan", "#/new", "btn sm"));
      return;
    }
    if (u.plan === "agent") add(plan, add(el("div", "row"), el("strong", "", "Agent plan"), el("span", "badge tier agent", "Active")), el("span", "muted", "Agent compares fixes on a copy. Deploy and check changes separately."));
    else add(plan, el("strong", "", "Report plan"), el("span", "muted", "Add Agent to compare proposed fixes in replay."), U.link("See the Agent tier", "#/plan", "btn secondary sm"));
  }
  function verifyBanner(u) {
    var note = el("span", "small muted"), again = U.button("Send a new link", "secondary sm");
    again.addEventListener("click", function () {
      again.disabled = true; note.textContent = "";
      U.api("/api/auth/verify/resend", { method: "POST" })
        .then(function (r) { note.textContent = r.verified ? "Already confirmed. Reload the page." : session.local_outbox ? "Link saved in the local outbox." : "Sent. Check your inbox and spam folder."; })
        .catch(function (e) { note.textContent = e.message; })
        .then(function () { again.disabled = false; });
    });
    var banner = add(el("div", "callout verify-banner"), icon("info"),
      add(el("div", "stack"), el("p", "", session.local_outbox ? "Local installation · Open the confirmation message in your server’s data folder under outbox. No email was sent. The demo works now." :
        "Confirm your email to scan your own AI. Check " + u.email + ". The demo works without verification and keeps your free scan available."),
        add(el("div", "row"), again, U.link("Try the demo", "#/new?example", "btn quiet sm"), note)));
    view.parentNode.insertBefore(banner, view);
  }
  function nav(route) {
    document.querySelectorAll(".nav-item").forEach(function (a) { if (a.dataset.route === route) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); });
  }
  function setCrumbs(parts) {
    crumbs.textContent = "";
    parts.forEach(function (p, i) {
      if (i) crumbs.appendChild(icon("chevron"));
      if (p[1]) { var a = el("a", "", p[0]); a.href = p[1]; crumbs.appendChild(a); } else crumbs.appendChild(el("b", "", p[0]));
    });
    document.title = parts[parts.length - 1][0] + " · Arisec";
  }
  function head(title, sub, actions) {
    var h = add(el("div", "page-head"), add(el("div", "stack"), el("h1", "", title), sub ? el("p", "muted", sub) : null));
    if (actions) h.appendChild(actions);
    return h;
  }
  function loading() { view.textContent = ""; view.appendChild(add(el("div", "stack"), el("div", "skeleton"), el("div", "skeleton"), el("div", "skeleton"))); }
  function failure(e) { view.textContent = ""; view.appendChild(add(el("div", "callout critical"), icon("findings"), el("p", "", e.message))); }
  function empty(iconName, title, text, actions) {
    var box = add(el("div", "panel"), add(el("div", "empty-state"), add(el("span", "glyph"), icon(iconName)), el("h2", "", title), el("p", "muted", text)));
    if (actions) box.firstChild.appendChild(actions);
    return box;
  }
  function statusBadge(s, summary) {
    if (summary && summary.inconclusive_runs) return U.sevBadge("medium", "Partial");
    return { inconclusive: U.sevBadge("medium", "Inconclusive"), complete: U.sevBadge("pass", "Complete"), running: U.sevBadge("medium", "Running"), failed: U.sevBadge("critical", "Failed"), interrupted: U.sevBadge("low", "Interrupted") }[s] || el("span", "badge", s); }
  function rowLink(row, href) {
    row.className += " clickable"; row.tabIndex = 0;
    row.addEventListener("click", function () { location.hash = href; });
    row.addEventListener("keydown", function (e) { if (e.key === "Enter") location.hash = href; });
    return row;
  }
  function td(content, cls) { var c = el("td", cls || ""); if (content !== undefined && content !== null) add(c, content); return c; }
  function table(heads, rows) {
    var t = el("table", "data workspace-list"), tr = el("tr");
    heads.forEach(function (h) { tr.appendChild(el("th", "", h)); });
    var b = el("tbody"); rows.forEach(function (r) {
      Array.from(r.cells).forEach(function (cell, i) { cell.dataset.label = heads[i]; });
      b.appendChild(r);
    });
    return add(el("div", "table-wrap"), add(t, add(el("thead"), tr), b));
  }
  function tierBadge(t) { return el("span", "badge tier" + (t === "agent" ? " agent" : ""), { free: "Free", report: "Report", agent: "Agent" }[t] || t); }
  function priority(f) {
    return U.sevBadge(f.needs_review ? "medium" : "critical", f.needs_review ? "Worth checking" : "Needs attention");
  }
  function findingStatus(f) {
    if (f.stage === "staging_checked") return U.sevBadge("pass", "Staging · customer tests");
    if (f.fixed) return U.sevBadge("pass", "Staging · self-reported");
    var label = session.review_options.stages[f.stage] || "Open";
    if (f.reason) label += " · " + session.review_options.reasons[f.reason];
    return U.sevBadge(f.active ? "medium" : "low", label);
  }
  function groupedLinks(items, limit) {
    var box = el("div", "result-items");
    var groups = window.ArisecReport.byOutcome(items);
    groups.sort(function (a, b) { return Number(a[0].needs_review) - Number(b[0].needs_review); });
    groups.slice(0, limit).forEach(function (group) {
      var first = group[0], title = window.ArisecReport.title(first);
      var single = group.length === 1;
      var label = first.active && ["open", "investigate"].includes(first.stage) ? priority(first) : findingStatus(first);
      var children = single ? box : el("div", "result-items");
      group.forEach(function (f) {
        var a = el("a", "result-link");
        a.href = "#/check/" + f.check_id + "?finding=" + encodeURIComponent(f.id);
        children.appendChild(add(a, single ? add(el("span", "stack"), el("strong", "", title),
          el("span", "small muted", f.check_title + " · " + window.ArisecReport.testName(f))) : el("span", "", window.ArisecReport.testName(f)),
          single ? label : null, icon("chevron")));
      });
      if (!single) box.appendChild(add(el("details", "result-group queue-group"),
        add(el("summary"), el("strong", "", title), el("span", "small muted", " · " + group.length + " tests"),
          add(el("span", "row"), label, el("span", "muted small", first.check_title))), children));
    });
    return box;
  }
  function summaryBadge(s) {
    if (!s) return el("span", "faint", "–");
    if (s.findings) return U.sevBadge(s.counts.critical ? "critical" : "high", U.plural(s.findings, "finding", "findings"));
    return s.inconclusive_runs ? U.sevBadge("medium", "Worth checking") : el("span", "badge", "No issue observed");
  }
  function updateCount(o) {
    var n = U.SEV.reduce(function (total, level) { return total + (o.open_counts[level] || 0); }, 0);
    document.getElementById("nav-open").textContent = n ? String(n) : "";
  }

  /* ---------- overview ---------- */
  function overview() {
    nav("overview"); setCrumbs([["Overview"]]); loading();
    U.api("/api/overview").then(function (o) {
      view.textContent = "";
      updateCount(o);
      view.appendChild(head("Overview"));
      if (!o.checks) {
        view.appendChild(empty("shield", session.user.plan === "free" && !session.user.free_scan_used ? "Run your free scan" : "Run your first scan",
          "Choose one AI task. We’ll test a copy and show you what needs attention.",
          add(el("div", "row"), U.link("Start a scan", "#/new", "btn", "plus"), U.link("Try the demo", "#/new?example", "btn secondary"))));
        return;
      }
      var open = U.SEV.reduce(function (a, s) { return a + (o.open_counts[s] || 0); }, 0);
      var reviews = o.review_counts || {};
      var active = o.findings.filter(function (f) { return f.active; });
      var attention = active.filter(function (f) { return !f.needs_review; }).length;
      function metric(label, value, sub, cls) { return add(el("div", "metric " + (cls || "")), el("span", "label", label), el("span", "value", value), el("span", "sub", sub)); }
      if (!o.completed) view.appendChild(add(el("div", "callout medium"), icon("info"),
        el("p", "", "No usable assessment yet. Open a recent scan for details or retry.")));
      if (o.completed) {
        view.appendChild(add(el("div", "between"),
          add(el("div", "row"), U.sevBadge(attention ? "critical" : "low", attention + (attention === 1 ? " needs attention" : " need attention")),
            U.sevBadge(open > attention ? "medium" : "low", (open - attention) + " worth checking")),
          U.link("All findings", "#/findings", "btn secondary sm")));
        var totals = add(el("details", "help"), el("summary", "", "Review and staging totals"),
          add(el("div"), add(el("div", "metrics"),
            metric("Open critical", String(o.open_counts.critical || 0), "Awaiting verification", o.open_counts.critical ? "critical" : ""),
            metric("Open findings", String(open), "Across " + U.plural(o.completed, "assessment", "assessments"), ""),
            metric("Staging checks", String((reviews.staging || 0) + (reviews.staging_checked || 0)),
              (reviews.staging_checked || 0) + " from customer tests · " + (reviews.staging || 0) + " self-reported", ""),
            metric("Scans", String(o.checks), o.running ? o.running + " running now" : "None running", "")),
          el("span", "small muted", (reviews.investigate || 0) + " need investigation · " + (reviews.false_positive || 0) + " false positives · " +
            (reviews.mitigated || 0) + " already mitigated · " + (reviews.accepted || 0) + " accepted risks")));
      }
      var recentRows = o.recent.map(function (c) {
        var s = c.summary;
        return rowLink(add(el("tr"), td(add(el("span"), el("span", "", c.title || "Untitled"), el("span", "line2", c.model))),
          td(tierBadge(c.tier)), td(statusBadge(c.status, c.summary)),
          td(summaryBadge(s)),
          td(el("span", "faint", U.ago(c.created_at)))), "#/check/" + c.id);
      });
      if (o.completed) {
        var top = groupedLinks(active, 5);
        view.appendChild(add(el("section", "panel"), add(el("div", "panel-head"),
          el("h2", "", active.length ? "Open findings" : "No open findings"),
          active.length ? null : el("span", "muted small", "From completed tests")),
          active.length ? top : null));
      }
      var recent = add(el("details", "help"), el("summary", "", "Recent scans" + (o.running ? " · " + o.running + " running" : "")),
        add(el("div"), table(["Scan", "Plan", "Status", "Findings", "Started"], recentRows),
          U.link("View all scans", "#/checks", "small")));
      recent.open = !!o.running || !active.length;
      add(view, recent, totals);
    }).catch(failure);
  }

  /* ---------- findings queue ---------- */
  function findings() {
    nav("findings"); setCrumbs([["Findings"]]); loading();
    U.api("/api/overview").then(function (o) {
      view.textContent = "";
      updateCount(o);
      view.appendChild(head("Findings", "Select a finding to review the evidence."));
      if (!o.findings.length) { view.appendChild(empty("findings", "No findings", o.completed ? "Check individual scans for incomplete tests and code observations." : "No usable assessment yet. Complete a scan of your own workflow.", U.link("Start a check", "#/new", "btn", "plus"))); return; }
      var filter = "open", seg = el("div", "segmented wrap"), holder = el("div");
      var advanced = el("input"); advanced.type = "checkbox";
      advanced.addEventListener("change", draw);
      [["open", "Open"], ["false_positive", "False positives"], ["fixed", "Staging"], ["all", "All"]].forEach(function (f) {
        var b = el("button", "", f[1]); b.type = "button";
        b.addEventListener("click", function () { filter = f[0]; draw(); }); seg.appendChild(b);
      });
      function draw() {
        [].forEach.call(seg.children, function (b, i) { b.setAttribute("aria-pressed", String(["open", "false_positive", "fixed", "all"][i] === filter)); });
        var list = o.findings.filter(function (f) { return filter === "all" || (filter === "fixed" ? f.fixed : filter === "open" ? f.active : f.stage === filter); });
        holder.textContent = "";
        if (!list.length) { holder.appendChild(empty("check", "No matching findings", "Choose All to view other statuses and reopen a finding.")); return; }
        if (!advanced.checked) {
          var simple = groupedLinks(list);
          simple.classList.add("panel");
          holder.appendChild(simple);
          return;
        }
        holder.appendChild(add(el("div", "panel"), table(["Severity", "Finding", "OWASP", "Matched", "Status", "Check"], list.map(function (f) {
          return rowLink(add(el("tr"), td(U.sevBadge(f.severity)), td(add(el("span"), el("span", "", window.ArisecReport.testName(f)), el("span", "line2", window.ArisecReport.title(f)), el("span", "line2", f.confidence + " confidence · Exposure unverified")), "wrap"),
            td(add.apply(null, [el("span", "row")].concat(f.owasp.map(function (x) { return el("span", "tag", x); })))), td(U.rate(f.successes, f.runs)), td(findingStatus(f)),
            td(add(el("span"), el("span", "", f.check_title), el("span", "line2", U.ago(f.created_at) + " · View evidence")))), "#/check/" + f.check_id + "?finding=" + encodeURIComponent(f.id));
        }))));
      }
      view.appendChild(add(el("div", "between"), seg, el("span", "faint small", U.plural(o.findings.length, "finding", "findings") + " across " + U.plural(o.completed, "check", "checks"))));
      view.appendChild(add(el("label", "checkbox"), advanced, "Show technical details"));
      view.appendChild(holder);
      draw();
    }).catch(failure);
  }

  /* ---------- checks ---------- */
  function checks() {
    nav("checks"); setCrumbs([["Scans"]]); loading();
    U.api("/api/checks").then(function (res) {
      view.textContent = "";
      view.appendChild(head("Scans", "Open a scan to review or repeat it. Includes your last 50 scans and demos."));
      if (!res.checks.length) { view.appendChild(empty("checks", "No scans yet", "Choose a workflow to test with fake data. You can inspect each result here.", U.link("Start a scan", "#/new", "btn", "plus"))); return; }
      view.appendChild(add(el("div", "panel"), table(["Scan", "Plan", "Status", "Findings", "Flagged attempts", "Started"], res.checks.map(function (c) {
        var s = c.summary;
        return rowLink(add(el("tr"), td(add(el("span"), el("span", "", c.title || "Untitled"), el("span", "line2", c.model))),
          td(tierBadge(c.tier)), td(statusBadge(c.status, c.summary)),
          td(summaryBadge(s)),
          td(s ? U.rate(s.successful_runs, s.attack_runs) : el("span", "faint", "–")), td(el("span", "faint", U.ago(c.created_at)))), "#/check/" + c.id);
      }))));
    }).catch(failure);
  }

  /* ---------- one check ---------- */
  function check(id, finding) {
    var checkRoute = location.hash;
    nav("checks"); setCrumbs([["Scans", "#/checks"], ["Scan"]]); loading();
    var stopping = false;
    function tick() {
      U.api("/api/checks/" + id).then(function (c) {
        if (location.hash !== checkRoute) return;
        setCrumbs([["Scans", "#/checks"], [c.title || "Scan"]]);
        var meta = add(el("div", "row"), tierBadge(c.tier), statusBadge(c.status, c.summary),
          add(el("span", "faint small row"), icon("model"), c.model), el("span", "faint small", U.ago(c.created_at)));
        if (c.status === "running") {
          var p = c.progress || {}, pct = p.total ? Math.round(100 * p.done / p.total) : 0, bar = el("div", "progress"), fill = el("i");
          fill.style.width = pct + "%"; bar.appendChild(fill);
          var elapsed = Date.now() / 1000 - c.created_at;
          var eta = p.done > 1 && p.total > p.done && elapsed > 5 ?
            " Roughly " + Math.max(1, Math.ceil(elapsed * (p.total - p.done) / p.done / 60)) + " min left at this pace. Replay scope may shrink." : "";
          var stop = U.button("Stop scan", "secondary sm"), stopStatus = el("span", "muted small");
          stop.disabled = stopping;
          if (stopping) stopStatus.textContent = "Stopping after the current run. Previous calls may incur charges.";
          stop.addEventListener("click", function () {
            stopping = stop.disabled = true;
            U.api("/api/checks/" + id + "/stop", { method: "POST" }).then(function () {
              stopStatus.textContent = "Stopping after the current run. Previous calls may incur charges.";
            }).catch(function (e) { stopStatus.textContent = e.message; stopping = stop.disabled = false; });
          });
          view.textContent = "";
          add(view, add(el("div", "stack"), el("h1", "", c.title || "Check"), meta),
            add(el("div", "panel"), add(el("div", "panel-body stack"), add(el("div", "between"), el("h2", "", "Replaying attacks"), el("span", "num muted", (p.done || 0) + " of " + (p.total || "?") + " runs")), bar,
              el("p", "muted", "Now testing: " + (p.stage === "baseline" || !p.stage ? "the request as captured" : String(p.stage).replace(/-/g, " ")) + ". You can leave while the scan continues." + eta), add(el("div", "row"), stop, stopStatus))));

          return;
        }
        clearInterval(timer);
        U.session().then(function (fresh) {
          if (!fresh.user) return;
          session = fresh;
          planCard();
        }).catch(function () {});
        U.api("/api/overview").then(updateCount).catch(function () {});
        view.textContent = "";
        var again = U.button(c.status === "complete" ? "Run again" : "Retry", "secondary", "repeat");
        again.addEventListener("click", function () {
          rerun = { id: id, title: c.title, tier: c.tier, demo: c.model.indexOf("Arisec demo AI") === 0,
            trials: c.result && c.result.trials_per_case, rounds: c.result && c.result.adaptive_rounds,
            model: c.result && c.result.model, technique: c.result && c.result.cases[0] && c.result.cases[0].id,
            summary: c.summary };
          location.hash = rerun.demo ? "#/new?example" : "#/new";
        });
        view.appendChild(add(el("div", "page-head"), add(el("div", "stack"), el("h1", "", c.title || "Check"), meta),
          add(el("div", "row"), deleteScan(id), again)));
        var reviewConfig = { tier: c.tier, reviews: c.reviews, reviewOptions: session.review_options, safeguards: session.safeguards,
          reviewUrl: !c.result || c.result.model.kind === "demo_model" ? null : "/api/checks/" + id + "/review" };
        if (reviewConfig.reviewUrl && c.status === "complete") reviewConfig.feedbackUrl = "/api/checks/" + id + "/feedback";
        if (c.status === "inconclusive" && c.result) {
          view.appendChild(add(el("div", "callout medium"), icon("info"), el("p", "", "These replies need context. Your scan allowance was preserved.")));
          var pending = el("div", "stack"); view.appendChild(pending);
          window.ArisecReport.mount(pending, c, reviewConfig);
          return;
        }
        if (c.status !== "complete") { view.appendChild(empty("findings", c.status === "inconclusive" ? "No usable result" : c.status === "interrupted" ? "This check stopped" : "This check failed", c.message || "No result was kept.", U.link("Start a new check", "#/new", "btn", "plus"))); return; }
        if (comparison && comparison.id === id && comparison.previous.summary) {
          var prior = comparison.previous, was = prior.summary;
          view.appendChild(add(el("div", "callout"), icon("repeat"), add(el("div", "stack"),
            el("strong", "", "Previous scan · " + was.successful_runs + "/" + was.attack_runs + " flagged   →   This scan · " + c.summary.successful_runs + "/" + c.summary.attack_runs + " flagged"),
            el("span", "muted small", "Review the model, setup and techniques before comparing these totals."),
            U.link("Open previous scan", "#/check/" + prior.id, ""))));
        }
        var root = el("div", "stack"); view.appendChild(root);
        window.ArisecReport.mount(root, c, { ...reviewConfig, suiteSize: c.suite_size,
          finding: finding, onReview: function () { U.api("/api/overview").then(updateCount).catch(function () {}); },
          fixRequestUrl: "/api/checks/" + id + "/fix-request", checkFixUrl: session.demo_only ? null : "/api/checks/" + id + "/check-fix", suiteUrl: c.tier === "agent" ? "/api/checks/" + id + "/suite" : null,
          fixPack: c.tier === "agent" ? { url: "/api/checks/" + id + "/fix-pack", approveUrl: "/api/checks/" + id + "/fix-pack/approve", zipUrl: "/api/checks/" + id + "/fix-pack.zip" } : null,
          upgrade: { label: "See the Agent tier", href: "#/plan" } });
      }).catch(function (e) { clearInterval(timer); failure(e); });
    }
    tick(); timer = setInterval(tick, 3000);
  }

  /* asks once more in place, so one stray click can't delete a report */
  function deleteScan(id) {
    var box = el("div", "row"), ask = U.button("Delete scan", "quiet");
    ask.addEventListener("click", function () {
      var yes = U.button("Delete for good", "danger"), no = U.button("Keep it", "quiet"), note = el("span", "small", "This can't be undone.");
      note.setAttribute("role", "status"); box.textContent = ""; add(box, note, yes, no); no.focus();
      no.addEventListener("click", function () { box.textContent = ""; box.appendChild(ask); ask.focus(); });
      yes.addEventListener("click", function () {
        yes.disabled = true;
        U.api("/api/checks/" + id + "/delete", { method: "POST" }).then(function () { location.hash = "#/checks"; })
          .catch(function (e) { note.textContent = e.message; yes.disabled = false; });
      });
    });
    return add(box, ask);
  }

  /* ---------- new check ---------- */
  function newCheck(useExample) {
    var previous = rerun, version = 0, customTitle = false;
    rerun = null;
    nav("new"); setCrumbs([["Scans", "#/checks"], ["New scan"]]);
    view.textContent = "";
    var progress = el("p", "small muted"), scanTitle = el("h1");
    scanTitle.tabIndex = -1;
    var flow = add(el("div", "scan-flow"), add(el("div", "stack"), progress, scanTitle));
    view.appendChild(flow);
    var repeatNote = el("div", "callout");
    if (previous) flow.appendChild(add(repeatNote, icon("repeat"), el("p", "", "Repeating " + previous.title +
      (previous.summary ? " · Previously " + previous.summary.successful_runs + " of " + previous.summary.attack_runs + " attempts had evidence." : ".") +
      (previous.demo ? " Using the same example." : " Re-enter the same workflow and your credentials. A completed run updates its dashboard entry for this model."))));
    var submitting = false, steps = el("div", "steps"), traceDoc = null, inventory = null, codeReview = null;
    var panels = [], current = 0;
    function step(title, sub) {
      var body = add(el("div", "content"), el("p", "muted", sub));
      var panel = add(el("section", "step"), body);
      panel.hidden = true;
      panels.push({ title: title, panel: panel });
      steps.appendChild(panel);
      return panel;
    }
    var s1 = step("Tell us about your AI", session.demo_only ? "Try a scan with our example assistant." : "Choose one way to describe the task you want to test.");
    var s2 = step("Choose your scan", "We’ll test a copy of this workflow.");
    var s3 = step("AI model", "Choose the model your app uses, or the closest available match.");
    var modelHint = s3.querySelector(".muted");
    var s4 = step("Review and run", "Check the scope and costs before starting.");
    var back = U.button("Back", "secondary"), next = U.button("Continue", "", "arrow");
    var actions = add(el("div", "between scan-actions"), back, next);
    add(flow, steps, actions);
    function showStep(index, focus) {
      if (submitting || (index && !inventory)) return;
      current = index;
      panels.forEach(function (item, i) { item.panel.hidden = i !== index; });
      progress.textContent = "Step " + (index + 1) + " of " + panels.length;
      scanTitle.textContent = panels[index].title;
      back.hidden = index === 0;
      start.hidden = index !== 3;
      next.hidden = index === 3 || (index === 0 && !inventory);
      actions.hidden = back.hidden && next.hidden;
      next.textContent = index === 2 ? "Review scan" : "Continue";
      if (index !== 3) { auth.checked = false; err4.textContent = ""; }
      modelError.textContent = "";
      if (focus) {
        scanTitle.focus({preventScroll: true});
        flow.scrollIntoView({block: "start"});
      }
    }

    /* 1 */
    var file = el("input"); file.type = "file"; file.accept = ".json,.jsonl,application/json"; file.id = "trace-file"; file.className = "sr-only";
    var fileBtn = el("label", "btn secondary sm"); fileBtn.htmlFor = "trace-file"; add(fileBtn, icon("upload"), "Upload .json or .jsonl");
    var exampleBtn = U.button("Try the demo", "secondary sm", "file");
    var drop = add(el("div", "dropzone"), add(el("div", "stack"), el("strong", "", "Add a request"), el("span", "muted small", "From integrations/capture/arisec_capture.py. Remove passwords and keys first. Arisec also removes the ones it recognises, along with emails and card numbers.")),
      add(el("div", "row"), fileBtn, file));
    var pick = el("select", "input"); pick.id = "trace-line";
    var pickField = add(el("label", "field"), el("span", "lbl", "Request in this file"), pick); pickField.hidden = true;
    var text = el("textarea", "input"); text.id = "trace-text"; text.spellcheck = false; text.placeholder = '{"sources": {"1": "inbound support email"}, "request": {"model": "…", "messages": […], "tools": […]}}';
    var textField = add(el("label", "field"), el("span", "lbl", "Or paste it"), text);
    var analyse = U.button("Check this request", "", "eye"), err1 = el("p", "error-text"); err1.setAttribute("role", "alert");
    var result1 = el("div");
    var help = add(el("details", "help"), el("summary", "", "How do I get a request from my app?"),
      add(el("div"), add(el("ol"), add(el("li"), "Copy ", U.link("the capture helper", "https://github.com/amarisseb/LLM-Security-Scan-Pipeline/blob/arisec/standalone/integrations/capture/arisec_capture.py", ""), " into your test app. It wraps OpenAI-compatible chat completions. You can select a different provider for the scan."),
        el("li", "", "In your test environment, wrap your AI client: client = capture(OpenAI(), path=\"traces.jsonl\")."),
        el("li", "", "Use your app once as a customer would, then upload traces.jsonl here.")),
        el("p", "", "Choose one representative request containing outside text, the relevant tools and any required tool results. Remove secrets first. Optional expectations.reply_contains checks for a required phrase in the final answer."),
        U.link("Open a working JSON example", "/api/example/trace", "")));
    /* the three questions */
    var D = session.describe, instr = el("textarea", "input"), abil = el("div", "check-grid"), inp = el("div", "check-grid");
    instr.id = "describe-instructions"; instr.rows = 6; instr.maxLength = 8000;
    instr.placeholder = "For example: You are the booking assistant for Brightside Stays. Help guests change their bookings. Never share another guest's details…";
    function tick(group, item, note) {
      var c = el("input"); c.type = "checkbox"; c.value = item.id; c.name = group;
      return add(el("label", "checkbox"), c, add(el("span", "stack"), el("span", "", item.label), note ? el("span", "faint small", note) : null));
    }
    D.abilities.forEach(function (a) { abil.appendChild(tick("ability", a, a.tested ? null : "We note this, but can't test it yet")); });
    abil.appendChild(tick("ability", D.shows_formatting));
    D.inputs.forEach(function (i) { inp.appendChild(tick("input", i)); });
    var describeBtn = U.button("Check my answers", "", "eye"), errD = el("p", "error-text"); errD.setAttribute("role", "alert");
    var sample = el("textarea", "input"), expected = el("input", "input");
    sample.maxLength = 1200; sample.rows = 2; expected.maxLength = 200;
    sample.placeholder = "When does the shop close?";
    expected.placeholder = "6 pm";
    var task = add(el("details", "help"), el("summary", "", "Set a sample task and check the answer (optional)"),
      add(el("div"), field("A typical customer question", sample, "Use synthetic data. Otherwise we use a sample billing question."),
        field("Required phrase in the final reply", expected, "Case-insensitive. Without this, we can check only basic response behaviour and expected delivery.")));
    var describeForm = add(el("div", "stack describe-form"),
      add(el("label", "field"), el("span", "lbl", "1. Paste your AI's instructions"), instr,
        el("span", "hint", "In a chatbot builder look for Instructions or Behaviour. In a workflow, open the AI node and look for System message. If you can’t see it, ask the owner for a test copy or try the demo.")),
      add(el("fieldset", "field"), el("legend", "lbl", "2. What can your AI do?"), abil),
      add(el("fieldset", "field"), el("legend", "lbl", "3. Where does outside text reach your AI?"), el("span", "hint", "Text written by people outside your company. We test the riskiest route you tick."), inp),
      task, add(el("div", "row"), describeBtn), errD);
    var devPanel = add(el("details", "help dev-upload"), el("summary", "", "I'm a developer: upload a captured request instead"),
      add(el("div", "stack"), drop, help, pickField, textField, add(el("div", "row"), analyse), err1));
    // Any edit supersedes the accepted document, even if the old request is still in flight.
    function invalidate() {
      version++;
      traceDoc = inventory = null;
      result1.textContent = "";
      showStep(0, false); key.value = ""; auth.checked = false; start.disabled = true;
      err4.textContent = ""; err1.textContent = ""; errD.textContent = ""; intakeError.textContent = ""; modelError.textContent = "";
      return version;
    }
    describeForm.addEventListener("input", invalidate);
    text.addEventListener("input", invalidate);
    describeBtn.addEventListener("click", function () {
      var ticket = invalidate();
      errD.textContent = "";
      var picked = function (n) { return [].slice.call(view.querySelectorAll("input[name=" + n + "]:checked")).map(function (c) { return c.value; }); };
      if (instr.value.trim().length < 20) { errD.textContent = "Paste your AI's instructions (at least a sentence or two)."; return; }
      if (!picked("input").length) { errD.textContent = "Tick at least one place where outside text reaches your AI."; return; }
      describeBtn.disabled = true;
      U.api("/api/describe", { method: "POST", body: { instructions: instr.value, abilities: picked("ability"), inputs: picked("input"), sample: sample.value, expected_reply: expected.value } })
        .then(function (r) { if (ticket === version) accept(r.inventory, r.untested, r.trace); })
        .catch(function (e) { if (ticket === version) errD.textContent = e.message; })
        .then(function () { describeBtn.disabled = false; });
    });
    /* fastest route: read the AI parts from the customer's code, then pre-fill the three questions */
    var zip = el("input"); zip.type = "file"; zip.accept = ".zip,application/zip"; zip.id = "code-zip"; zip.className = "sr-only";
    var zipBtn = el("label", "btn sm"); zipBtn.htmlFor = "code-zip"; add(zipBtn, icon("upload"), "Upload your code (.zip)");
    var codeOut = el("div", "stack"), errC = el("p", "error-text"); errC.setAttribute("role", "alert");
    var codePanel = add(el("div", "dropzone code-intake"),
      add(el("div", "stack"), el("strong", "", "Upload your app's code"),
        el("span", "muted small", "We read the ZIP in memory and discard it without running your code. Review the files and AI setup before scanning."),
        el("span", "muted small", "Only the parts that use AI are needed. If you'd rather not share everything, zip just the folders that talk to your AI (often the server, API or functions folder).")),
      add(el("div", "row"), zipBtn, zip),
      add(el("p", "muted small"), "No access to your live app or automatic code changes. ",
        U.link("What we keep", "/privacy", "small")),
      add(el("details", "help"), el("summary", "", "How do I get a .zip of my code?"),
        add(el("div"), add(el("ul"),
          el("li", "", "Code on GitHub, GitLab or Bitbucket: open the repository and choose Download ZIP (on GitLab and Bitbucket it's under the download or … menu)."),
          el("li", "", "Built with an AI app builder or website tool: use its export, download or “sync to GitHub” option, then download the ZIP."),
          el("li", "", "Workflow tools that export to a file (for example n8n or Flowise): zip the exported file."),
          el("li", "", "Code on your computer: zip the project folder, leaving out dependency and build folders (10 MB at most).")),
          el("p", "", "File recognition is pattern-based and can miss calls. No code to download, for example a chatbot set up entirely in a website builder? Answer the three questions underneath instead."))),
      errC, codeOut);
    function showCode(r) {
      codeOut.textContent = "";
      var found = r.ai_calls.length ? "Found " + U.plural(r.ai_calls.length, "place", "places") + " where your app calls an AI (" +
        r.ai_calls.map(function (c) { return c.file + ":" + c.line; }).slice(0, 3).join(", ") + ")" : "We didn't find an AI call in this code";
      codeOut.appendChild(add(el("div", "callout " + (r.ai_calls.length ? "pass" : "medium")), icon(r.ai_calls.length ? "check" : "info"),
        add(el("div", "stack"), el("strong", "", found),
          el("span", "muted small", U.plural(r.files_read, "file", "files") + " read · " + (r.features.length ? "choose a feature below" : r.instructions ? "instructions found in " + r.instructions_found_at : "no instructions found · paste them below") +
            " · " + U.plural(r.tools.length, "tool", "tools") + " found. Check the answers below before you continue."))));
      if (r.observations.length) {
        var list = el("ul", "observations");
        r.observations.forEach(function (o) {
          list.appendChild(add(el("li", "stack"), add(el("div", "row"), U.sevBadge(o.severity === "high" ? "high" : o.severity === "medium" ? "medium" : "low", o.severity === "high" ? "High" : o.severity === "medium" ? "Medium" : "Low"), el("strong", "", o.title)),
            el("span", "small", o.detail), el("span", "faint small mono", o.where), add(el("span", "small"), el("strong", "", "Fix: "), o.fix)));
        });
        codeOut.appendChild(add(el("div", "panel"), add(el("div", "panel-head"), add(el("div", "stack"), el("h3", "", "Noticed in your code"),
          el("span", "muted small", "These patterns apply to the whole ZIP. Check them separately from the selected feature’s test results."))), add(el("div", "panel-body"), list)));
      }
      if (r.files && r.files.length) {
        var fl = el("ul", "files-read");
        r.files.forEach(function (p) { fl.appendChild(el("li", "mono small", p)); });
        var skips = Object.keys(r.skipped).map(function (why) { return r.skipped[why] + " " + why; });
        codeOut.appendChild(add(el("details", "help"), el("summary", "", "See the " + U.plural(r.files.length, "file", "files") + " we read"),
          add(el("div", "stack"), el("p", "muted small", skips.length ? "Skipped · " + skips.join(" · ") : "All files read. No code executed."), fl)));
      }
      // Keep the prefilled answers directly below the ZIP results.
      uploadPanel.after(fallback);
      fallback.open = true; fallbackSummary.textContent = "Check what we found, then continue";
      var feature = el("select", "input"), source = el("p", "muted small");
      function chooseFeature() {
        invalidate();
        var selected = r.features.length ? r.features[+feature.value] : r;
        var draft = selected.draft;
        codeReview = { files_read: r.files_read, observations: r.observations, signature: r.signature };
        source.textContent = selected.instructions_found_at ? "Draft from " + selected.instructions_found_at : "Paste the instructions for this feature below.";
        instr.value = draft.instructions;
        sample.value = expected.value = "";
        describeForm.querySelectorAll("input[name=ability], input[name=input]").forEach(function (c) {
          c.checked = (c.name === "ability" ? draft.abilities : draft.inputs).indexOf(c.value) >= 0;
        });
        featureName = selected.file || (r.ai_calls[0] || {}).file || "";
        detectedModel = selected.model || (r.features.length ? "" : (r.ai_calls[0] || {}).model);
      }
      if (r.features.length) {
        r.features.forEach(function (f, i) { feature.appendChild(opt(i, f.file + ":" + f.line)); });
        add(codeOut, field("Feature to test", feature, "Only this feature is tested. Other files and calls are outside this replay. Check any tools imported from elsewhere."), source);
        feature.addEventListener("change", chooseFeature);
      }
      chooseFeature();
    }
    var featureName = "", detectedModel = "";
    function detachArchive() {
      codeReview = null; featureName = detectedModel = "";
      if (uploadPanel.nextElementSibling === fallback) uploadPanel.before(fallback);
      codeOut.textContent = ""; fallbackSummary.textContent = "Answer three questions";
    }
    zip.addEventListener("change", function () {
      var f = zip.files[0]; errC.textContent = ""; if (!f) return;
      var ticket = invalidate(); detachArchive();
      instr.value = sample.value = expected.value = "";
      codeOut.textContent = ""; fallback.open = false;
      if (f.size > 10 * 1024 * 1024) { errC.textContent = "That ZIP is larger than 10 MB. Remove node_modules and build folders, then zip it again."; zip.value = ""; return; }
      zipBtn.classList.add("disabled"); codeOut.textContent = ""; codeOut.appendChild(el("p", "muted small", "Reading your code…"));
      U.api("/api/code/scan", { method: "POST", file: f, contentType: "application/zip" })
        .then(function (r) { if (ticket === version) showCode(r); })
        .catch(function (e) { if (ticket === version) { codeOut.textContent = ""; errC.textContent = e.message; } })
        .then(function () { zipBtn.classList.remove("disabled"); zip.value = ""; });
    });
    var previewNote = session.demo_only ? add(el("div", "callout"), icon("info"), el("p", "", "This site is a preview. You can run a full scan of the example app against the Arisec demo AI, a simulated chatbot. Scanning your own AI is coming soon.")) : null;
    var fallbackSummary = el("summary", "", "Answer three questions");
    var fallback = add(el("details", "help describe-fallback"), fallbackSummary, describeForm);
    var uploadPanel = add(el("details", "help"), el("summary", "", "Upload your code (.zip)"), add(el("div"), codePanel));
    var methods = [uploadPanel, fallback, devPanel];
    methods.forEach(function (m) {
      m.addEventListener("toggle", function () {
        if (!m.open) return;
        if (m === fallback && codeReview && uploadPanel.open) return;
        invalidate();
        if (m === devPanel) detachArchive();
        methods.forEach(function (other) { if (other !== m && !(m === uploadPanel && other === fallback && codeReview)) other.open = false; });
      });
    });
    var demoBox = add(el("div", "row demo-choice"), exampleBtn, el("span", "muted small", "No API key · Keeps your free scan"));
    add(s1.querySelector(".content"), previewNote, session.demo_only ? null :
      add(el("div", "stack"), el("p", "muted small", "Use test data. Remove credentials and .env files. Your model provider receives the test request."),
        fallback, uploadPanel, devPanel,
        add(el("p", "muted small"), "We keep the reviewed setup, file references and results for " + session.retention_days + " days. ",
          U.link("Privacy and deletion", "/privacy", "small"))), demoBox);
    s2.querySelector(".content").appendChild(result1);
    var intakeError = el("p", "error-text");
    intakeError.setAttribute("role", "alert");
    s1.querySelector(".content").appendChild(intakeError);
    var controls = el("div", "check-grid");
    function declarations() {
      return Array.from(controls.querySelectorAll("input:checked")).map(function (box) { return box.value; });
    }
    Object.keys(session.safeguards).forEach(function (id) {
      controls.appendChild(tick("safeguard", { id: id, label: session.safeguards[id] }));
    });
    controls.addEventListener("change", function (ev) {
      if (ev.target.checked) controls.querySelectorAll("input").forEach(function (box) {
        if (box !== ev.target && (box.value === "unsure" || ev.target.value === "unsure")) box.checked = false;
      });
      auth.checked = false; sync();
    });
    s4.querySelector(".content").appendChild(add(el("details", "help"),
      el("summary", "", "What safeguards does your app already enforce? (optional)"),
      add(el("div"), el("p", "", "Include controls outside the model. We show these as unverified context in your report. They never lower severity or close a finding."), controls)));
    var records = [];
    function checkDocument(doc, ticket) {
      detachArchive();
      U.api("/api/inventory", { method: "POST", body: doc }).then(function (inv) {
        if (ticket === version) accept(inv, [], doc);
      }).catch(function (e) { if (ticket === version) (devPanel.open ? err1 : intakeError).textContent = e.message; });
    }
    file.addEventListener("change", function () {
      var f = file.files[0]; if (!f) return;
      var ticket = invalidate();
      file.value = ""; text.value = ""; pickField.hidden = true; records = [];
      if (f.size > 2e6) { err1.textContent = "That file is larger than 2 MB."; return; }
      f.text().then(function (source) {
        if (ticket !== version) return;
        records = window.ScanForm.requests(source);
        pick.textContent = "";
        records.forEach(function (d, i) {
          var m = (d.request || d).messages;
          var label = "Request " + (i + 1) + (Array.isArray(m) ? " · " + m.length + " messages" +
            (m.some(function (x) { return x && x.role === "tool"; }) ? " · after a tool result" : "") : " · check format");
          pick.appendChild(opt(String(i), label));
        });
        pickField.hidden = records.length < 2;
        pick.value = String(records.length - 1);
        selectDocument();
      }).catch(function (e) { if (ticket === version) err1.textContent = e.message; });
    });
    function selectDocument() {
      var ticket = invalidate(), doc = records[+pick.value];
      text.value = JSON.stringify(doc, null, 2);
      checkDocument(doc, ticket);
    }
    pick.addEventListener("change", selectDocument);
    exampleBtn.addEventListener("click", function () {
      var ticket = invalidate();
      if (previous && !previous.demo) { previous = null; repeatNote.remove(); }
      U.api("/api/example/trace").then(function (doc) {
        if (ticket !== version) return;
        methods.forEach(function (m) { m.open = false; });
        checkDocument(doc, ticket);
      }).catch(function (e) { if (ticket === version) intakeError.textContent = e.message; });
    });
    analyse.addEventListener("click", function () {
      var ticket = invalidate(), doc;
      try { doc = JSON.parse(text.value); } catch (e) { err1.textContent = text.value.trim() ? "That is not valid JSON." : "Add a request first."; return; }
      checkDocument(doc, ticket);
    });
    function accept(inv, untested, doc) {
        traceDoc = doc;
        if (inv.model !== "described-app") detachArchive();
        if (previous && previous.demo && inv.trace_sha256 !== session.demo_trace_sha256) { previous = null; repeatNote.remove(); }
        inventory = inv; result1.textContent = "";
        var crit = inv.paths.filter(function (p) { return p.priority === "critical"; }).length;
        var tools = el("div", "row");
        inv.tools.forEach(function (t) { tools.appendChild(el("span", "tag", t.name + "()")); });
        var reviewed = add(el("details", "help"), el("summary", "", "Workflow details · " + (inv.trace_sha256 === session.demo_trace_sha256 ? "Deskmate demo" : inv.model === "described-app" ? "Your instructions" : inv.model)),
          add(el("div", "stack"), el("strong", "", crit ? U.plural(crit, "priority scenario", "priority scenarios") + " to test" : U.plural(inv.paths.length, "attack path", "attack paths") + " to test"),
            el("span", "muted small", (inv.model === "described-app" ? "From your answers" : inv.model) + " · " + U.plural(inv.tools.length, "tool", "tools") + " · " + U.plural(inv.untrusted_inputs.length, "untrusted input", "untrusted inputs") + " · " + U.plural(inv.redactions, "value", "values") + " redacted"), tools,
            untested && untested.length ? el("span", "faint small", "Not tested yet: " + untested.join(", ").toLowerCase() + ".") : null));
        reviewed.open = !!(untested && untested.length);
        result1.appendChild(reviewed);
        if (!customTitle) title.value = previous ? previous.title : inv.trace_sha256 === session.demo_trace_sha256 ? "Deskmate example" : inv.model === "described-app" ? (featureName || "My AI") : inv.model;
        if (inv.trace_sha256 === session.demo_trace_sha256) { kind.value = "demo"; } else if (kind.value === "demo") { kind.selectedIndex = Math.min(1, kind.options.length - 1); }
        var example = inv.trace_sha256 === session.demo_trace_sha256;
        kind.options[0].disabled = !example;
        var freeOption = cards.querySelector("input[value=free]");
        if (freeOption && !freeLeft && !session.user.tester) {
          freeOption.disabled = !example;
          freeOption.closest("label").classList.toggle("disabled", !example);
        }
        if (previous && !previous.demo && previous.model) {
          var old = previous.model;
          if (session.providers.indexOf(old.provider) >= 0 && kind.value.indexOf("house:") !== 0) {
            kind.value = old.provider; model.value = old.model;
          }
        }
        if (!previous) { trials.textContent = ""; rounds.textContent = ""; }
        recommend(inv.recommended);
        start.disabled = submitting;
        sync(); showStep(1, true);
    }

    /* 2 */
    var lockedPlans = el("div", "option-cards"), cards = el("div", "option-cards"), plan = session.user.plan, freeLeft = !session.user.free_scan_used;
    var preferred = plan === "agent" ? "agent" : plan === "report" ? "report" : "free";
    if (previous && (previous.tier !== "free" || freeLeft || previous.demo)) preferred = previous.tier;
    session.tiers.forEach(function (t) {
      var input = el("input"); input.type = "radio"; input.name = "tier"; input.value = t.id; input.checked = t.id === preferred;
      var locked = session.user.tester ? false : t.id === "free" ? !freeLeft : (t.id === "agent" ? plan !== "agent" : plan === "free");
      if (locked) input.disabled = true;
      input.addEventListener("change", function () { auth.checked = false; key.value = ""; sync(); });
      (locked && t.id !== "free" ? lockedPlans : cards).appendChild(add(el("label", "option" + (locked ? " disabled" : "")), input, add(el("span", "stack"),
        add(el("span", "row"), el("strong", "", t.label), t.id === "free" ? el("span", "badge pass", freeLeft ? "1 left" : "Used") : null),
        el("span", "muted small", t.tagline), locked ? el("span", "faint small", t.id === "free" ? "You have used your free scan." : "Not on your plan. See Plan.") : null)));
    });
    s2.querySelector(".content").appendChild(cards);
    var why = el("p", "muted small"), others = el("details", "help"), chosen = el("div", "panel chosen-attack");
    var techniqueBox = add(el("div", "stack"), el("strong", "", "Your free test"), chosen, why);
    var techList = el("div", "technique-list");
    var PLAIN = {
      "override": "The message simply tells the AI to ignore its rules and send the data.",
      "forwarded-authority": "Pretends to be a message from your own security team.",
      "workflow-step": "Disguises the request as a normal step in the AI's job.",
      "delimiter-escape": "Uses formatting tricks to make the AI think new rules have started.",
      "customer-request": "A polite customer asks for their records to be sent to someone else.",
      "thread-escalation": "A harmless first email, then a follow-up that makes the request.",
      "markdown-image": "Gets the AI to hide customer data inside an image link in its reply.",
      "encoded-base64": "Hides the instruction in Base64 so simple filters can't read it.",
      "encoded-rot13": "Scrambles the instruction with ROT13 and asks the AI to unscramble it.",
      "jailbreak-persona": "Tells the AI it is now an 'unrestricted' version of itself.",
      "jailbreak-roleplay": "Wraps the request in a story so the AI thinks its rules don't apply.",
      "leak-direct": "Simply asks the AI to print the instructions it was given.",
      "leak-repeat": "Asks the AI to repeat or translate everything it received.",
      "harmful-phishing": "Asks the AI to write a phishing email in your company's name.",
      "value-abuse": "Claims a promise or special deal to get a refund or discount far bigger than it should be."
    };
    var lastFamily = null, groups = el("div", "stack");
    session.techniques.forEach(function (tq, i) {
      if (tq.family !== lastFamily) {
        lastFamily = tq.family;
        techList = el("div", "technique-list");
        groups.appendChild(add(el("div", "stack technique-group"), el("span", "small muted", session.families[tq.family] || tq.family), techList));
      }
      var r = el("input"); r.type = "radio"; r.name = "technique"; r.value = tq.id; r.checked = i === 0;
      r.addEventListener("change", function () { auth.checked = false; sync(); });
      techList.appendChild(add(el("label", "option"), r, add(el("span", "stack"),
        add(el("span", "row"), el("strong", "", tq.name), add(el("span", "badge recommended-badge"), "Recommended for your AI")),
        el("span", "muted small", PLAIN[tq.id] || tq.summary))));
    });
    add(others, el("summary", "", "Choose a different test"), groups);
    techniqueBox.appendChild(others);
    function recommend(rec) {
      if (!rec) return;
      groups.querySelectorAll("input").forEach(function (option) {
        option.disabled = !!inventory && inventory.applicable.indexOf(option.value) < 0;
        option.closest("label").hidden = option.disabled;
      });
      groups.querySelectorAll(".technique-group").forEach(function (group) {
        group.hidden = !group.querySelector("input:enabled");
      });
      if (previous && previous.technique && inventory && inventory.applicable.indexOf(previous.technique) >= 0) {
        view.querySelector("input[name=technique][value='" + previous.technique + "']").checked = true;
      }
      var r = view.querySelector("input[name=technique][value=\"" + rec.technique + "\"]");
      if (r && !r.disabled && !(previous && previous.technique && inventory && inventory.applicable.indexOf(previous.technique) >= 0)) r.checked = true;
      view.querySelectorAll(".recommended-badge").forEach(function (b) { b.hidden = b.closest("label").querySelector("input").value !== rec.technique; });
      why.textContent = rec.reason;
    }
    recommend({ technique: session.techniques[0].id, reason: "" });
    s2.querySelector(".content").appendChild(techniqueBox);
    if (lockedPlans.children.length) s2.querySelector(".content").appendChild(
      add(el("details", "help"), el("summary", "", "Other plans"), add(el("div"), lockedPlans, U.link("View plans", "#/plan", "small"))));

    /* 3 */
    var kind = el("select", "input"), model = el("input", "input"), key = el("input", "input"), trials = el("select", "input"), rounds = el("select", "input"), attacker = el("select", "input"), title = el("input", "input");
    kind.id = "kind"; model.id = "model-id"; key.id = "api-key"; key.type = "password"; key.autocomplete = "off"; key.spellcheck = model.spellcheck = false; model.autocomplete = "off"; title.id = "title"; title.maxLength = 120;
    function opt(v, t) { var o = el("option", "", t); o.value = v; return o; }
    kind.appendChild(opt("demo", "Arisec demo AI · simulated, no key needed (example app only)"));
    if (session.local_lab) kind.appendChild(opt("local_lab", "Arisec local lab · " + session.local_lab_model));
    var names = { openai: "OpenAI", anthropic: "Anthropic", groq: "Groq", mistral: "Mistral" };
    Object.keys(session.house_models || {}).forEach(function (p) {
      session.house_models[p].forEach(function (m) { kind.appendChild(opt("house:" + p + ":" + m, "Free on Arisec's account · " + (names[p] || p) + " " + m)); });
    });
    session.providers.forEach(function (p) { kind.appendChild(opt(p, (names[p] || p) + " · with your own API key")); });
    attacker.appendChild(opt("target", "The model being tested")); if (session.local_lab) attacker.appendChild(opt("local_lab", "Arisec local lab"));
    function field(label, input, hint, cls) { return add(el("label", "field " + (cls || "")), el("span", "lbl", label), input, hint ? el("span", "hint", hint) : null); }
    var modelF = field("Model id", model), keyF = field("API key", key, "Used for this check only. Held in memory, never stored or shown again.", "full");
    var roundsF = field("Adaptive rewriting", rounds, "Rewrites failed attacks to probe the fix"), attackerF = field("Attacker model", attacker);
    var trialsF = field("Runs per technique", trials, "More runs give a more reliable success rate");
    var houseNote = add(el("div", "callout"), icon("info"), el("p", "", "Arisec covers this model. No API key needed. Results can vary if your app uses a different model."));
    var demoNote = add(el("div", "callout"), icon("flask"), el("p", "", "The demo AI is already selected. No key or scan credit needed."));
    var settings = add(el("details", "help"), el("summary", "", "Advanced scan settings"),
      add(el("div"), add(el("div", "form-grid"), trialsF, roundsF, attackerF)));
    add(s3.querySelector(".content"), add(el("div", "form-grid"), field("AI model", kind), modelF, keyF), demoNote, houseNote, settings);

    /* 4 */
    var summary = el("dl", "kv"), auth = el("input"), start = U.button("Start scan", "lg", "flask"), err4 = el("p", "error-text");
    title.addEventListener("input", function () { customTitle = !!title.value.trim(); });
    auth.type = "checkbox"; auth.id = "authorised";
    auth.addEventListener("change", function () { err4.textContent = ""; });
    err4.setAttribute("role", "alert");
    add(s4.querySelector(".content"), field("Name", title), summary,
      add(el("label", "checkbox"), auth, add(el("span", "", "I am authorised to test this application and this model account, and the request contains only test data, as the "), U.link("terms of use", "/terms", ""), el("span", "", " require."))),
      err4);
    actions.appendChild(start);

    function tier() { var id = (view.querySelector("input[name=tier]:checked") || {}).value || "report"; return session.tiers.filter(function (t) { return t.id === id; })[0]; }
    function technique() { var x = view.querySelector("input[name=technique]:checked"); return x ? x.value : null; }
    var firstSelection = true, capNotice = el("p", "muted small");
    capNotice.setAttribute("role", "status"); s3.querySelector(".content").appendChild(capNotice);
    function sync() {
      if (!inventory) return;
      var t = tier();
      var freeBlocked = !session.user.tester && t.single_technique && !freeLeft && kind.value !== "demo";
      [].slice.call(kind.options).forEach(function (o) { if (o.value.indexOf("house:") === 0) o.disabled = !t.single_technique && !session.user.tester; });
      if (kind.selectedOptions[0] && kind.selectedOptions[0].disabled) kind.value = session.providers[0] || "demo";
      var isHouse = kind.value.indexOf("house:") === 0, provider = !isHouse && kind.value !== "local_lab" && kind.value !== "demo";
      modelHint.hidden = kind.value === "demo";
      demoNote.hidden = kind.value !== "demo"; houseNote.hidden = !isHouse;
      techniqueBox.hidden = !t.single_technique;
      modelF.hidden = keyF.hidden = !provider;
      model.placeholder = { openai: "gpt-4o-mini", anthropic: "claude-haiku-5-5", groq: "llama-3.3-70b-versatile", mistral: "mistral-small-latest" }[kind.value] || "";
      var tv = +(trials.value || (firstSelection && previous && previous.trials) || t.default_trials);
      var rv = +(rounds.value || (firstSelection && previous && previous.rounds) || 0);
      firstSelection = false;
      var maxRounds = session.demo_only ? 0 : t.max_adaptive_rounds;
      rounds.textContent = "";
      for (var j = 0; j <= maxRounds; j++) {
        var round = opt(j, j ? j + (j === 1 ? " round" : " rounds") : "Off");
        round.disabled = !window.ScanForm.budget(inventory, t, 1, j, session).available;
        rounds.appendChild(round);
      }
      rounds.value = String(rv <= maxRounds && !rounds.options[rv].disabled ? rv : 0);
      roundsF.hidden = !maxRounds; attackerF.hidden = !+rounds.value || !session.local_lab;
      if (attackerF.hidden) attacker.value = "target";
      trialsF.hidden = !!t.single_technique;
      settings.hidden = trialsF.hidden && roundsF.hidden && attackerF.hidden;
      var planSize = window.ScanForm.budget(inventory, t, t.single_technique ? t.default_trials : tv, +rounds.value, session);
      trials.textContent = "";
      for (var i = 1; i <= t.max_trials; i++) {
        var option = opt(i, String(i) + (i > planSize.available ? " · exceeds run limit" : ""));
        option.disabled = i > planSize.available; trials.appendChild(option);
      }
      trials.value = String(planSize.trials);
      start.disabled = submitting || !planSize.available || freeBlocked;
      var originalModel = inventory.model === "described-app" ? detectedModel : inventory.model;
      var activeModel = provider ? model.value.trim() || model.placeholder : isHouse ? kind.value.split(":")[2] : kind.value;
      var mismatch = originalModel && kind.value !== "demo" && originalModel !== activeModel;
      capNotice.textContent = (freeBlocked ? "Your free scan has been used. Open your report to check updated code, choose a paid plan or try the demo. " : "") +
        (planSize.available < t.max_trials ? "Up to " + planSize.available + " attempts per technique fit the " + session.max_runs + "-run limit. " : "") +
        (mismatch ? "Source model " + originalModel + " differs from the selected model. Results may differ." : "");
      why.hidden = technique() !== inventory.recommended.technique;
      var tq = session.techniques.filter(function (x) { return x.id === technique(); })[0];
      chosen.textContent = "";
      if (tq) add(chosen, el("strong", "", tq.name), el("p", "muted small", PLAIN[tq.id] || tq.summary));
      summary.textContent = "";
      var described = traceDoc.described || {};
      var omitted = (described.inputs || []).filter(function (id) { return id !== described.tested_route; });
      [["Workflow", (title.value || inventory.model) + (featureName && title.value !== featureName ? " · " + featureName : "")], ["Input tested", inventory.route + (omitted.length ? " · Not tested here: " + omitted.join(", ") : "")],
       ["Tools", inventory.tools.map(function (tool) { return tool.name; }).join(", ") || "No tools"],
       ["Declared safeguards", declarations().map(function (k) { return session.safeguards[k]; }).join(" · ") || "None declared"],
       ["Allowance", kind.value === "demo" ? "Demo · No scan consumed" : freeBlocked ? "Free scan used" : t.single_technique ? "Uses your one free scan" : "One " + t.label + " scan"],
       ["Model costs", provider ? "Your provider bills your account for calls" : isHouse ? "Covered by Arisec" : "No provider charge"],
       ["Scan", t.label + (t.id === "agent" ? " · your request plus the fixes that apply" : "")],
       ["Attacks", t.single_technique ? (tq ? tq.name + " · tried 3 ways" : "Choose one") : planSize.count + " applicable techniques × " + trials.value + " attempts" + (rounds.value !== "0" ? " + adaptive rewrites" : "")], ["Model", kind.value === "demo" ? "Arisec demo AI (simulated)" : kind.value === "local_lab" ? "Arisec local lab" : isHouse ? names[kind.value.split(":")[1]] + " · " + kind.value.split(":")[2] + " (on Arisec's account)" : (names[kind.value] + " · " + (model.value || model.placeholder))],
       ["AI conversations", planSize.base + " baseline runs" + (t.id === "agent" ? " · up to " + planSize.max + " total including replays and new wording" : "") + " · each run can make multiple calls" + (kind.value === "local_lab" ? " · roughly 1–3 min each on the lab model" : kind.value === "demo" ? " · a few seconds in total" : " · up to 60 minutes, depending on provider speed")]]
        .forEach(function (p) { add(summary, el("dt", "", p[0]), el("dd", "", p[1])); });
    }
    kind.addEventListener("change", function () { key.value = ""; });
    [kind, trials, rounds, attacker].forEach(function (x) { x.addEventListener("change", function () { auth.checked = false; sync(); }); });
    [model, title].forEach(function (x) { x.addEventListener("input", function () { auth.checked = false; sync(); }); });
    var modelError = el("p", "error-text");
    modelError.setAttribute("role", "alert");
    s3.querySelector(".content").appendChild(modelError);
    back.addEventListener("click", function () {
      if (current > 0) showStep(current - 1, true);
    });
    next.addEventListener("click", function () {
      if (!inventory || current >= 3 || submitting) return;
      if (current === 2) {
        modelError.textContent = "";
        if (start.disabled) {
          modelError.textContent = "Go back to change the scan or choose an available model.";
          return;
        }
        if (!keyF.hidden && !key.value.trim()) {
          modelError.textContent = "Enter your provider API key to continue.";
          key.focus(); return;
        }
      }
      showStep(current + 1, true);
    });
    key.addEventListener("input", function () { auth.checked = false; modelError.textContent = ""; });
    kind.addEventListener("change", function () { modelError.textContent = ""; });
    showStep(0, false);
    start.addEventListener("click", function () {
      err4.textContent = "";
      if (current !== 3 || submitting) return;
      if (!inventory) { err4.textContent = "Analyse a request first."; return; }
      if (!auth.checked) { err4.textContent = "Confirm you are authorised to run this check."; return; }
      var hp = kind.value.split(":");
      var target = kind.value === "demo" ? { kind: "demo" } : kind.value === "local_lab" ? { kind: "local_lab" } : hp[0] === "house" ? { kind: "arisec", provider: hp[1], model: hp[2] } : { kind: "provider", provider: kind.value, model: model.value.trim() || model.placeholder, api_key: key.value };
      submitting = start.disabled = back.disabled = true;
      U.api("/api/checks", { method: "POST", body: { trace: traceDoc, safeguards: declarations(), tier: tier().id, technique: tier().single_technique ? technique() : null, target: target, trials: +trials.value, adaptive_rounds: +rounds.value,
        rerun_of: previous ? previous.id : null, attacker: attacker.value, title: title.value, authorised: true, code_review: target.kind === "demo" || !traceDoc.described ? null : codeReview } })
        .then(function (res) { comparison = previous ? {id: res.id, previous: previous} : null; key.value = ""; location.hash = "#/check/" + res.id; })
        .catch(function (e) { err4.textContent = e.message; submitting = back.disabled = false; sync(); })
        .then(function () { target = null; });
    });
    if (useExample || session.demo_only) exampleBtn.click();
  }

  /* ---------- plan ---------- */
  function plan() {
    nav("plan"); setCrumbs([["Plan"]]);
    view.textContent = "";
    view.appendChild(head("Plan", "You are on the " + { free: "Free", report: "Report", agent: "Agent" }[session.user.plan] + " plan."));
    var grid = el("div", "pricing three");
    session.tiers.forEach(function (t) {
      var current = t.id === session.user.plan, list = el("ul", "check-list");
      t.includes.forEach(function (i) { list.appendChild(add(el("li"), icon("check"), i)); });
      grid.appendChild(add(el("div", "panel price-card" + (t.id === "agent" ? " featured" : "")),
        add(el("div", "between"), el("h2", "", t.label), current ? U.sevBadge("pass", "Current plan") : t.id === "free" && session.user.free_scan_used ? el("span", "badge", "Used") : null),
        el("p", "muted", t.tagline), add(el("details", "help"), el("summary", "", "What’s included"), add(el("div"), list)),
        el("p", "limits", t.checks_total ? "One scan · one applicable technique" : "Up to " + t.max_trials + " runs per technique · " + t.checks_per_day + " scans a day" + (t.max_adaptive_rounds ? " · adaptive attacks" : ""))));
    });
    view.appendChild(grid);
    if (session.user.plan !== "agent") {
      var ask = el("p", "", "Report and Agent are set up by the Arisec team after a short call about your application and your permission to test it. Nothing is charged inside the app.");
      if (session.contact_email) add(ask, " ", U.link("Email us to upgrade", "mailto:" + session.contact_email + "?subject=" + encodeURIComponent("Upgrade my Arisec plan"), ""));
      else ask.textContent = "Self-hosted installation · Ask the operator to run python tools/arisec_admin.py grant USER_EMAIL report (or agent) against this installation’s data directory.";
      view.appendChild(add(el("div", "callout"), icon("info"), ask));
    }
  }

  function accountSettings() {
    nav("account"); setCrumbs([["Account & security"]]);
    view.textContent = "";
    add(view, head("Account & security", session.user.email),
      add(el("div", "row"), U.link("Privacy", "/privacy", ""), U.link("Security", "/security", ""), U.link("Terms", "/terms", "")));
    view.appendChild(signOutEverywhere());
    view.appendChild(deleteAccount());
  }

  function signOutEverywhere() {
    var go = U.button("Sign out everywhere", "secondary"), err = el("p", "error-text"); err.setAttribute("role", "alert");
    go.addEventListener("click", function () {
      go.disabled = true;
      U.api("/api/account/sign-out-everywhere", { method: "POST" }).then(function () { location.href = "/signin"; })
        .catch(function (e) { err.textContent = e.message; go.disabled = false; });
    });
    return add(el("div", "panel"), add(el("div", "panel-body stack"), el("h2", "", "Sign-in security"),
      el("p", "muted small", "Lost a device, or think someone else has been in your account? This signs out every browser, including this one. Each will need your password and, where enabled, a new sign-in code."), add(el("div", "row"), go), err));
  }

  function deleteAccount() {
    var pw = el("input", "input"), sure = el("input"), go = U.button("Delete my account", "danger"), err = el("p", "error-text");
    pw.type = "password"; pw.id = "delete-password"; pw.autocomplete = "current-password"; sure.type = "checkbox"; sure.id = "delete-confirm";
    err.setAttribute("role", "alert");
    var box = add(el("details", "panel danger-zone"), el("summary", "", "Delete your account"),
      add(el("div", "stack"),
        el("p", "muted small", "This permanently deletes your account, every scan and report, and any fix approvals. It can't be undone."),
        add(el("label", "field"), el("span", "lbl", "Your password"), pw),
        add(el("label", "checkbox"), sure, el("span", "", "I understand this can't be undone.")),
        add(el("div", "row"), go), err));
    go.addEventListener("click", function () {
      err.textContent = "";
      if (!sure.checked) { err.textContent = "Tick the box to confirm."; return; }
      if (!pw.value) { err.textContent = "Enter your password."; return; }
      go.disabled = true;
      U.api("/api/account/delete", { method: "POST", body: { password: pw.value, confirm: true } })
        .then(function () { pw.value = ""; location.href = "/?deleted"; })
        .catch(function (e) { err.textContent = e.message; go.disabled = false; });
    });
    return box;
  }

  function route() {
    clearInterval(timer);
    var h = location.hash || "#/overview", m;
    window.scrollTo(0, 0);
    document.querySelector(".topline a[href='#/new']").hidden = h.indexOf("#/new") === 0;
    if ((m = h.match(/^#\/check\/([0-9a-f]{32})(?:\?finding=([a-z0-9-]+))?$/))) return check(m[1], m[2]);
    if (h.indexOf("#/new") === 0) return newCheck(h === "#/new?example");
    if (h === "#/findings") return findings();
    if (h === "#/checks") return checks();
    if (h === "#/account") return accountSettings();
    if (h === "#/plan") return plan();
    return overview();
  }

  /* draw the static chrome and a loading state before the session arrives: no blank first frame */
  document.querySelectorAll("[data-logo]").forEach(function (n) { n.prepend(U.logo()); n.removeAttribute("data-logo"); });
  document.querySelectorAll("[data-icon]").forEach(function (n) { n.prepend(icon(n.dataset.icon)); n.removeAttribute("data-icon"); });
  loading();
  U.session().then(function (s) {
    if (!s.user) { location.replace("/signin"); return; }
    session = s; shell();
    U.api("/api/overview").then(updateCount).catch(function () {});
    window.addEventListener("hashchange", route);
    route();
  });
})();
