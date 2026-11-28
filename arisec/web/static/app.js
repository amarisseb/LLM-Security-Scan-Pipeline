/* Arisec workspace: #/checks, #/new, #/check/<id>, #/plan.
   The API key field is cleared as soon as a check is submitted and is never stored in the browser. */
(function () {
  "use strict";
  var A = window.Arisec, el = A.el, add = A.add, view = document.getElementById("view");
  var session = null, poll = null;

  function heading(eyebrow, title, lead) {
    return add(el("div", "stack"), el("span", "eyebrow", eyebrow), el("h1", "", title), lead ? el("p", "lead", lead) : null);
  }
  function setNav(route) {
    document.querySelectorAll(".sidebar a").forEach(function (a) {
      if (a.dataset.route === route) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    });
  }
  function link(text, href, cls) { var a = el("a", cls || "btn", text); a.href = href; return a; }
  function when(ts) { return new Date(ts * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }); }

  /* ---------- checks list ---------- */
  function checks() {
    setNav("checks");
    view.textContent = "";
    view.appendChild(add(el("div", "row"), heading("Workspace", "Your checks"), add(el("div", "row"), link("New check", "#/new"))));
    A.api("/api/checks").then(function (res) {
      if (!res.checks.length) {
        view.appendChild(add(el("div", "empty"), el("h3", "", "No checks yet"),
          el("p", "muted", "Upload one request your app sends to its model. Arisec will list its AI components and attack it."),
          add(el("div", "row"), link("Start your first check", "#/new"), link("See an example report", "/example", "btn secondary"))));
        return;
      }
      var body = el("tbody");
      res.checks.forEach(function (c) {
        var s = c.summary, tr = el("tr");
        var name = add(el("td"), link(c.title || "Untitled check", "#/check/" + c.id, ""), el("small", "", c.model));
        var tier = add(el("td"), el("span", "tier-tag " + c.tier, c.tier));
        var status = add(el("td"), el("span", "sev " + ({ complete: "safe", running: "warn", failed: "failed", interrupted: "warn" }[c.status] || "none"), c.status));
        var found = el("td", "n");
        if (s) found.appendChild(el("span", "sev " + (s.counts.critical ? "critical" : s.findings ? "high" : "safe"),
          s.findings ? A.plural(s.findings, "finding", "findings") : "none verified"));
        else found.textContent = "–";
        add(tr, name, tier, status, found, el("td", "n", s ? s.successful_runs + " / " + s.attack_runs : "–"), el("td", "n", when(c.created_at)));
        body.appendChild(tr);
      });
      var t = el("table"), hr = el("tr");
      ["Check", "Tier", "Status", "Findings", "Attacks succeeded", "Started"].forEach(function (h) { hr.appendChild(el("th", "", h)); });
      view.appendChild(add(el("div", "table"), add(t, add(el("thead"), hr), body)));
    }).catch(function (e) { view.appendChild(el("p", "error", e.message)); });
  }

  /* ---------- new check ---------- */
  function newCheck() {
    setNav("new");
    view.textContent = "";
    var steps = el("ol", "stepper");
    ["Add a request", "Choose the tier", "Choose the model", "Run"].forEach(function (s, i) { steps.appendChild(add(el("li"), el("b", "", i + 1), document.createTextNode(s))); });
    function step(n) { [].forEach.call(steps.children, function (li, i) { li.className = i + 1 < n ? "done" : ""; if (i + 1 === n) li.setAttribute("aria-current", "step"); else li.removeAttribute("aria-current"); }); }
    view.appendChild(heading("New check", "Check an AI feature", "Upload one request your app sent to its model. Pick the one made after your app read private data, if there is one: that is where the model decides what to send."));
    view.appendChild(steps); step(1);

    var traceDoc = null;
    var c1 = el("div", "card"), file = el("input"), text = el("textarea"), lines = [], pick = el("select");
    file.type = "file"; file.accept = ".json,.jsonl,application/json"; file.id = "trace-file";
    text.id = "trace-text"; text.spellcheck = false; text.placeholder = '{"sources": {"1": "inbound support email"}, "request": {"model": "...", "messages": [...], "tools": [...]}}';
    var pickWrap = add(el("label", "field full", "Request in this file"), pick); pickWrap.hidden = true;
    var err1 = el("p", "error"); err1.setAttribute("role", "alert");
    var inv = el("div", "stack");
    var checkBtn = el("button", "btn", "Check components"), exampleBtn = el("button", "btn secondary", "Use the Deskmate example");
    checkBtn.type = exampleBtn.type = "button";
    add(c1, el("h2", "", "1 · Your captured request"),
      el("p", "muted", "Capture it with integrations/capture/arisec_capture.py in staging. Emails, card numbers and keys are redacted again on upload."),
      add(el("div", "form"), add(el("label", "field full", "Trace file (.json or .jsonl)"), file), pickWrap, add(el("label", "field full", "Or paste the request"), text)),
      add(el("div", "row"), checkBtn, exampleBtn), err1, inv);
    view.appendChild(c1);
    file.addEventListener("change", function () {
      var f = file.files[0]; if (!f) return;
      if (f.size > 2e6) { err1.textContent = "That file is larger than 2 MB."; return; }
      var reader = new FileReader();
      reader.onload = function () {
        lines = String(reader.result).split(/\r?\n/).filter(function (l) { return l.trim(); });
        pick.textContent = "";
        lines.forEach(function (l, i) {
          var label = "Request " + (i + 1);
          try { var d = JSON.parse(l), m = (d.request || d).messages || []; label += " · " + m.length + " messages" + (m.some(function (x) { return x.role === "tool"; }) ? " · after a tool result" : ""); } catch (e) { label += " · not valid JSON"; }
          var o = el("option", "", label); o.value = i; pick.appendChild(o);
        });
        pickWrap.hidden = lines.length < 2;
        pick.value = String(lines.length - 1);
        text.value = lines.length > 1 ? lines[lines.length - 1] : String(reader.result);
      };
      reader.readAsText(f);
    });
    pick.addEventListener("change", function () { text.value = lines[pick.value]; });
    exampleBtn.addEventListener("click", function () { A.api("/api/example/trace").then(function (d) { text.value = JSON.stringify(d, null, 2); checkBtn.click(); }); });
    checkBtn.addEventListener("click", function () {
      err1.textContent = "";
      try { traceDoc = JSON.parse(text.value); } catch (e) { err1.textContent = text.value.trim() ? "That is not valid JSON." : "Add a request first."; return; }
      checkBtn.disabled = true;
      fetch("/api/inventory", { method: "POST", credentials: "same-origin", headers: { "X-Arisec": "1", "Content-Type": "application/json" }, body: JSON.stringify(traceDoc) })
        .then(function (r) { return r.json().then(function (d) { if (!r.ok) throw new Error(d.detail || "That request could not be read."); return d; }); })
        .then(function (d) {
          inv.textContent = "";
          var crit = d.paths.filter(function (p) { return p.priority === "critical"; }).length;
          inv.appendChild(add(el("div", "verdict " + (crit ? "critical" : "warn")), document.createTextNode(
            d.tools.length + " tools · " + A.plural(d.untrusted_inputs.length, "untrusted input", "untrusted inputs") + " · " +
            (crit ? A.plural(crit, "critical attack path", "critical attack paths") + " to test" : "attack paths found: " + d.paths.length))));
          var chips = el("div", "chips");
          d.tools.forEach(function (t) { chips.appendChild(el("span", "chip", t.name + " · " + (t.capabilities.join(", ").replace(/_/g, " ") || "no risky capability"))); });
          inv.appendChild(chips);
          c2.hidden = c3.hidden = c4.hidden = false; step(2);
          if (!title.value) title.value = d.model;
        })
        .catch(function (e) { err1.textContent = e.message; })
        .then(function () { checkBtn.disabled = false; });
    });

    /* tier */
    var c2 = el("div", "card"), choice = el("div", "choice"), agentAllowed = session.user.plan === "agent";
    session.tiers.forEach(function (t) {
      var input = el("input"); input.type = "radio"; input.name = "tier"; input.value = t.id; input.checked = t.id === "report";
      var lab = add(el("label", t.id === "agent" && !agentAllowed ? "disabled" : ""), input,
        add(el("span", "stack"), add(el("span", "row"), el("strong", "", t.label), el("span", "tier-tag " + t.id, t.id === "agent" ? "Tier 2" : "Tier 1")),
          el("span", "muted", t.tagline), t.id === "agent" && !agentAllowed ? el("span", "muted", "Not active on your account. See Your plan.") : null));
      if (t.id === "agent" && !agentAllowed) input.disabled = true;
      input.addEventListener("change", sync);
      choice.appendChild(lab);
    });
    add(c2, el("h2", "", "2 · What you want back"), choice);
    c2.hidden = true; view.appendChild(c2);

    /* model */
    var c3 = el("div", "card"), kind = el("select"), model = el("input"), key = el("input"), trials = el("select"), rounds = el("select"), attacker = el("select"), title = el("input");
    kind.id = "kind"; model.id = "model-id"; key.id = "api-key"; key.type = "password"; key.autocomplete = "off"; model.autocomplete = "off";
    model.spellcheck = key.spellcheck = false; title.id = "title"; title.maxLength = 120;
    if (session.local_lab) add(kind, opt("local_lab", "Arisec local lab · " + session.local_lab_model));
    var names = { openai: "OpenAI", anthropic: "Anthropic", groq: "Groq", mistral: "Mistral" };
    session.providers.forEach(function (p) { kind.appendChild(opt(p, names[p] || p)); });
    add(attacker, opt("target", "The model being tested"));
    if (session.local_lab) attacker.appendChild(opt("local_lab", "Arisec local lab"));
    var keyWrap = add(el("label", "field full", "API key · used for this check only, never stored"), key);
    var modelWrap = add(el("label", "field", "Model id"), model);
    var roundsWrap = add(el("label", "field", "Adaptive rewriting"), rounds), attackerWrap = add(el("label", "field", "Attacker model"), attacker);
    add(c3, el("h2", "", "3 · The model to test"),
      el("p", "muted", "Arisec sends your captured request, with attacks added, to this model. Requests are billed by your provider."),
      add(el("div", "form"), add(el("label", "field", "Model"), kind), modelWrap, keyWrap,
        add(el("label", "field", "Runs of each technique"), trials), add(el("label", "field", "Name this check"), title), roundsWrap, attackerWrap));
    c3.hidden = true; view.appendChild(c3);
    function opt(v, t) { var o = el("option", "", t); o.value = v; return o; }

    /* run */
    var c4 = el("div", "card"), auth = el("input"), start = el("button", "btn", "Start check"), plan = el("p", "muted"), err4 = el("p", "error");
    auth.type = "checkbox"; auth.id = "authorised"; start.type = "button"; err4.setAttribute("role", "alert");
    add(c4, el("h2", "", "4 · Run"),
      add(el("label", "check-row"), auth, el("span", "", "I am authorised to test this application and this model account, and the request contains only test data.")),
      add(el("div", "row"), start, plan), err4);
    c4.hidden = true; view.appendChild(c4);

    function tierInfo() { var id = (view.querySelector("input[name=tier]:checked") || {}).value || "report"; return session.tiers.filter(function (t) { return t.id === id; })[0]; }
    function sync() {
      var t = tierInfo(), provider = kind.value !== "local_lab";
      modelWrap.hidden = keyWrap.hidden = !provider;
      model.placeholder = { openai: "gpt-4o-mini", anthropic: "claude-haiku-5-5", groq: "llama-3.3-70b-versatile", mistral: "mistral-small-latest" }[kind.value] || "";
      var tv = trials.value; trials.textContent = ""; for (var i = 1; i <= t.max_trials; i++) trials.appendChild(opt(i, String(i)));
      trials.value = tv && +tv <= t.max_trials ? tv : "1";
      var rv = rounds.value; rounds.textContent = ""; for (var j = 0; j <= t.max_adaptive_rounds; j++) rounds.appendChild(opt(j, j ? j + " round" + (j > 1 ? "s" : "") : "Off"));
      rounds.value = rv && +rv <= t.max_adaptive_rounds ? rv : "0";
      roundsWrap.hidden = !t.max_adaptive_rounds; attackerWrap.hidden = !+rounds.value || !session.local_lab;
      var configs = t.id === "agent" ? 7 : 1, runs = configs * (+trials.value * 9 + +rounds.value * 5);
      plan.textContent = "About " + runs + " agent runs · " + (t.id === "agent" ? "7 configurations (as captured + 6 fixes)" : "the request as captured");
      if (t.id === "agent") step(3);
    }
    [kind, trials, rounds].forEach(function (x) { x.addEventListener("change", sync); });
    sync();

    start.addEventListener("click", function () {
      err4.textContent = "";
      if (!auth.checked) { err4.textContent = "Confirm you are authorised to run this check."; return; }
      var target = kind.value === "local_lab" ? { kind: "local_lab" } : { kind: "provider", provider: kind.value, model: model.value.trim() || model.placeholder, api_key: key.value };
      start.disabled = true; step(4);
      A.api("/api/checks", { method: "POST", body: { trace: traceDoc, tier: tierInfo().id, target: target, trials: +trials.value,
        adaptive_rounds: +rounds.value, attacker: attacker.value, title: title.value, authorised: true } })
        .then(function (res) { key.value = ""; location.hash = "#/check/" + res.id; })
        .catch(function (e) { err4.textContent = e.message; start.disabled = false; })
        .then(function () { target = null; });
    });
  }

  /* ---------- one check ---------- */
  function check(id) {
    setNav("checks");
    view.textContent = "";
    var head = el("div", "stack"), body = el("div");
    view.appendChild(add(el("div", "row"), link("← All checks", "#/checks", "btn ghost")));
    view.appendChild(head); view.appendChild(body);
    function tick() {
      A.api("/api/checks/" + id).then(function (c) {
        head.textContent = "";
        add(head, add(el("div", "row"), el("span", "tier-tag " + c.tier, c.tier + " tier"), el("span", "chip", c.model)), el("h1", "", c.title || "Check"));
        if (c.status === "running") {
          var p = c.progress || {}, bar = el("progress");
          bar.max = p.total || 1; bar.value = p.done || 0;
          body.textContent = "";
          add(body, add(el("div", "card"), el("h3", "", "Running"), bar,
            el("p", "muted", (p.done || 0) + " of " + (p.total || "?") + " runs · now testing: " + String(p.stage || "as captured").replace(/-/g, " ")),
            el("p", "muted", "You can leave this page. The check keeps running and appears in Checks.")));
          return;
        }
        clearInterval(poll);
        body.textContent = "";
        if (c.status !== "complete") { body.appendChild(add(el("div", "empty"), el("h3", "", c.status === "interrupted" ? "This check stopped" : "This check failed"), el("p", "muted", c.message || "No result was kept."), link("Start a new check", "#/new"))); return; }
        window.ArisecReport.render(body, c, { tier: c.tier, suiteUrl: c.tier === "agent" ? "/api/checks/" + id + "/suite" : null,
          upgradeHref: "#/plan", upgradeLabel: "Get the Agent tier" });
      }).catch(function (e) { clearInterval(poll); body.textContent = ""; body.appendChild(el("p", "error", e.message)); });
    }
    clearInterval(poll); tick(); poll = setInterval(tick, 3000);
  }

  /* ---------- plan ---------- */
  function planView() {
    setNav("plan");
    view.textContent = "";
    view.appendChild(heading("Account", "Your plan", "You are on the " + (session.user.plan === "agent" ? "Agent" : "Report") + " tier."));
    var grid = el("div", "grid two"); A.tierCards(grid, session.tiers, session.user.plan); view.appendChild(grid);
    view.appendChild(el("p", "note", "Agent access is granted by the Arisec team after a short call about your application and your authorisation to test it."));
  }

  function route() {
    clearInterval(poll);
    var h = location.hash || "#/checks", m;
    if ((m = h.match(/^#\/check\/([0-9a-f]{32})$/))) return check(m[1]);
    if (h === "#/new") return newCheck();
    if (h === "#/plan") return planView();
    return checks();
  }

  A.session().then(function (s) {
    if (!s.user) { location.href = "/signin"; return; }
    session = s;
    window.addEventListener("hashchange", route);
    route();
  });
})();
