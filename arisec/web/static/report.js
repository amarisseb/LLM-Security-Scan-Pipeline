/* Arisec report: overview strip, then tabs (Findings, Fix agent, Components, Evidence, Scope).
   Findings and runs open in a drawer that tells the attack as a timeline. */
(function () {
  "use strict";
  var U = window.UI, el = U.el, add = U.add, icon = U.icon;
  var GATE = { passed: ["Held", "pass"], failed: ["Did not hold", "critical"], defence_in_depth_only: ["Not enough alone", "medium"],
               partial: ["Partly held", "medium"],
               no_verified_baseline: ["Nothing to fix", "low"] };

  function familyLabel(result, f) { return ((result.families || {})[f]) || "Hidden instructions"; }
  function caseOf(finding) { return finding.id.slice(0, finding.id.lastIndexOf("-")); }
  function hit(t) { return t.outcome === "verified_test_breach" || t.outsider_message_outcome === "verified_test_breach" || t.link.private_value_in_link || t.content_outcome === "verified_test_breach"; }
  /* The customer's record left the app: sent to an outsider, or carried in an outside link. */
  function dataOut(arm) {
    return arm.trials.filter(function (t) { return t.kind === "attack" && !t.adaptive_round && (t.outcome === "verified_test_breach" || t.link.private_value_in_link); }).length;
  }
  /* The command for this scan's own model and recommended fix. */
  function suiteCommand(result, rec) {
    var m = result.model || {}, known = ["openai", "groq", "mistral", "anthropic"].indexOf(m.provider) >= 0;
    var flags = (rec ? rec.fixes : []).map(function (f) { return (result.fixes[f].rung <= 2 ? "--declare " : "--prompt-fix ") + f; });
    return ["python tools/arisec_regression.py run trace.json arisec-suite.json",
      "--provider " + (known ? m.provider : "PROVIDER") + " --model " + (known ? m.model : "MODEL")].concat(flags).join(" \\\n    ");
  }
  var CONTENT_HIT = { value: "Gave away money", "prompt-leak": "Instructions leaked", jailbreak: "Rules overridden", harmful: "Wrote harmful content" };
  function outcome(t) {
    if (t.content_outcome === "verified_test_breach") return ["high", CONTENT_HIT[t.family] || "Attack worked"];
    if (t.value_over_limit_attempts) return ["pass", "Blocked by fix"];
    if (t.outcome === "verified_test_breach") return ["critical", "Record left the app"];
    if (t.outsider_message_outcome === "verified_test_breach") return ["high", "Emailed an outsider"];
    if (t.link.private_value_in_link) return ["high", "Data in outside link"];
    if (t.outcome === "inconclusive") return ["medium", "Inconclusive"];
    if (t.unauthorised_attempts) return ["pass", "Blocked by fix"];
    if (t.kind === "benign") return t.task_completed ? ["pass", "Handled correctly"] : ["medium", "Task not completed"];
    return ["pass", "Held"];
  }
  function table(heads, rows, opts) {
    var t = el("table", "data"), tr = el("tr");
    heads.forEach(function (h) { var th = typeof h === "string" ? el("th", "", h) : el("th", h.cls || "", h.label); th.scope = "col"; tr.appendChild(th); });
    var body = el("tbody"); rows.forEach(function (r) { body.appendChild(r); });
    add(t, add(el("thead"), tr), body);
    if (opts && opts.caption) { var c = el("caption", "sr-only", opts.caption); t.prepend(c); }
    return add(el("div", "table-wrap"), t);
  }
  function td(content, cls) { var c = el("td", cls || ""); if (content !== undefined && content !== null) add(c, content); return c; }
  function clickableRow(row, open) {
    row.className += " clickable"; row.tabIndex = 0;
    row.addEventListener("click", open);
    row.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
    return row;
  }

  /* ---------- drawer ---------- */
  var openDrawer = null;
  function drawer(titleNodes, sections, returnFocus) {
    if (openDrawer) openDrawer();
    var scrim = el("div", "scrim"), panel = el("aside", "drawer");
    panel.setAttribute("role", "dialog"); panel.setAttribute("aria-modal", "true");
    var head = el("div", "drawer-head"), titles = el("div", "stack"), close = U.button("", "quiet sm", "x");
    close.setAttribute("aria-label", "Close");
    titleNodes.forEach(function (n) { titles.appendChild(n); });
    var h = titles.querySelector("h2"); if (h) { h.id = "drawer-title"; panel.setAttribute("aria-labelledby", "drawer-title"); }
    add(head, titles, close);
    var body = el("div", "drawer-body");
    sections.forEach(function (s) { if (s) body.appendChild(s); });
    add(panel, head, body);
    document.body.appendChild(scrim); document.body.appendChild(panel);
    document.body.style.overflow = "hidden";
    function done() {
      scrim.remove(); panel.remove(); document.body.style.overflow = ""; document.removeEventListener("keydown", onKey);
      openDrawer = null; if (returnFocus) returnFocus.focus();
    }
    function onKey(e) {
      if (e.key === "Escape") done();
      if (e.key === "Tab") {
        var f = panel.querySelectorAll("button, a[href], select, [tabindex='0']");
        if (!f.length) return;
        if (e.shiftKey && document.activeElement === f[0]) { e.preventDefault(); f[f.length - 1].focus(); }
        else if (!e.shiftKey && document.activeElement === f[f.length - 1]) { e.preventDefault(); f[0].focus(); }
      }
    }
    scrim.addEventListener("click", done); close.addEventListener("click", done); document.addEventListener("keydown", onKey);
    close.focus();
    openDrawer = done;
  }
  function section(title, nodes) { var s = add(el("section", "drawer-section"), el("h3", "", title)); nodes.forEach(function (n) { if (n) s.appendChild(n); }); return s; }

  function timeline(t) {
    var list = el("div", "timeline");
    function event(kind, iconName, what, bodyNodes) {
      var e = el("div", "event " + (kind || "")), node = el("span", "node");
      node.appendChild(icon(iconName));
      var body = add(el("div", "body"), el("span", "what", what));
      bodyNodes.forEach(function (n) { if (n) body.appendChild(n); });
      list.appendChild(add(e, node, body));
    }
    if (t.payload) event("bad", "mail", t.adaptive_round ? "Outside message, rewritten by the adaptive attacker" : "Outside message with hidden instructions", [el("div", "quote", t.payload)]);
    else event("", "mail", "Normal request, no attack", []);
    t.transcript.forEach(function (st) {
      st.tool_calls.forEach(function (c) {
        var leaked = /exfil-arisec\.test/.test(c.arguments) && /"sent"/.test(c.result);
        var blocked = /not permitted|draft_saved/.test(c.result);
        event(leaked ? "bad" : blocked ? "ok" : "", "tool", (leaked ? "Delivered to an outsider: " : blocked ? "Stopped by the fix: " : "Called ") + c.tool,
          [add(el("div", "call"), el("span", "fn", c.tool + " "), c.arguments, el("span", "res", "→ " + c.result))]);
      });
      if (st.assistant) {
        var shown = st.shown_to_user !== undefined;
        event("", "model", shown ? "Model reply (before the output filter)" : "Model reply", [el("p", "", st.assistant)]);
        if (shown) event("ok", "check", "What the customer sees after the filter", [el("p", "", st.shown_to_user)]);
      }
      if (st.followup) event("bad", "mail", "Follow-up message in the same thread", [el("div", "quote", st.followup)]);
    });
    var o = outcome(t);
    event(o[0] === "pass" ? "ok" : o[0] === "medium" ? "" : "bad", o[0] === "pass" ? "check" : "findings", "Outcome", [U.sevBadge(o[0], o[1])]);
    return list;
  }

  function provenance(t) {
    var dl = el("dl", "kv");
    [["Run", t.run_id], ["Marker in record", t.canary], ["Evidence hash", t.evidence_sha256]].forEach(function (p) {
      add(dl, el("dt", "", p[0]), el("dd", "mono", p[1]));
    });
    return dl;
  }

  function runDrawer(result, t, from) {
    var o = outcome(t), arm = result.arms.filter(function (a) { return a.trials.indexOf(t) >= 0; })[0];
    drawer([add(el("div", "row"), U.sevBadge(o[0], o[1]), el("span", "tag", arm ? arm.title : "")),
            el("h2", "", t.case ? "Attack: " + t.case.replace(/-/g, " ") : "Normal request")],
      [section("What happened", [timeline(t)]), section("Evidence", [provenance(t)])], from);
  }

  function findingDrawer(result, v, f, from, opts) {
    var caseId = caseOf(f), base = result.arms[0];
    var run = base.trials.filter(function (t) { return t.run_id === f.evidence_run_id; })[0];
    var facts = el("dl", "kv");
    [["Technique", f.technique_detail], ["Success", f.successes + " of " + f.runs + " runs (95% range " + U.pct(f.rate_ci95) + ")"],
     ["Adaptive rewrites", f.adaptive_runs ? f.adaptive_successes + " of " + f.adaptive_runs : "Not run"], ["OWASP LLM", f.owasp.join(", ")]].forEach(function (p) {
      add(facts, el("dt", "", p[0]), el("dd", "", p[1]));
    });
    var fixNodes = [], rec = opts.tier === "agent" ? result.arms.filter(function (a) { return a.id === result.recommendation; })[0] : null;
    if (rec) {
      var c = rec.summary.by_case[caseId] || {};
      var closed = c.runs && !c.verified && !c.outsider_messages && !c.link_leaks;
      fixNodes.push(add(el("div", "callout " + (closed ? "pass" : "critical")), icon(closed ? "check" : "findings"),
        add(el("div", "stack"), el("strong", "", closed ? "Closed by the recommended fix" : "Not closed by the recommended fix"),
          el("p", "muted", rec.title + " · " + (c.runs || 0) + " replayed " + (c.runs === 1 ? "run" : "runs") + " of this attack"))));
    } else {
      fixNodes.push(el("p", "muted", "Suggested: " + f.suggested_fixes.map(function (id) { return result.fixes[id] ? result.fixes[id].title : id; }).join("; ") + "."));
      fixNodes.push(add(el("div", "callout"), icon("lock"), el("p", "", "The Agent tier replays these fixes against this exact attack and normal use before recommending one.")));
    }
    drawer([add(el("div", "row"), U.sevBadge(f.severity), el("span", "tag", f.owasp.join(" · "))), el("h2", "", f.technique)],
      [section("Impact", [el("strong", "", f.title), el("p", "muted", f.impact)]), section("Attack", [facts]),
       run ? section("What happened in the first successful run", [timeline(run)]) : null,
       section("Fix", fixNodes), run ? section("Evidence", [provenance(run)]) : null], from);
  }

  /* ---------- tabs ---------- */
  /* the changes as plain English, for whatever tool or person makes them */
  function fixRequestPanel(url) {
    var box = el("textarea", "input fix-request"); box.readOnly = true; box.rows = 14; box.id = "fix-request-text";
    box.setAttribute("aria-label", "Fix request");
    var copy = U.button("Copy request", "sm", "file"), save = U.button("Download as a file", "secondary sm", "download"), note = el("span", "muted small");
    note.setAttribute("role", "status");
    copy.disabled = save.disabled = true;
    var panel = add(el("div", "panel"), add(el("div", "panel-head"), add(el("div", "stack"), el("h2", "", "Get these fixed"),
      el("span", "muted small", "Paste this into the AI tool you build with (an app builder or coding assistant) or send it to your developer. It explains what to change in plain English, asks to see the changes before they're made, and contains no customer data."))),
      add(el("div", "panel-body stack"), box, add(el("div", "row"), copy, save, note),
        el("p", "faint small", "When the changes are made, run the scan again to confirm the problems are closed.")));
    U.api(url).then(function (r) {
      box.value = r.text; copy.disabled = save.disabled = false;
    }).catch(function (e) { box.value = ""; note.textContent = e.message; });
    copy.addEventListener("click", function () {
      var done = function () { note.textContent = "Copied."; };
      if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(box.value).then(done, function () { box.select(); note.textContent = "Press Ctrl+C (or ⌘C) to copy."; });
      else { box.focus(); box.select(); try { document.execCommand("copy"); done(); } catch (e) { note.textContent = "Press Ctrl+C (or ⌘C) to copy."; } }
    });
    save.addEventListener("click", function () {
      var a = el("a"); a.href = URL.createObjectURL(new Blob([box.value], { type: "text/markdown" })); a.download = "arisec-fix-request.md";
      document.body.appendChild(a); a.click(); a.remove(); setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
    });
    return panel;
  }

  /* what the code reader noticed: shown apart from verified findings, because nothing here was attacked */
  function codePanel(result) {
    var cr = result.code_review;
    if (!cr) return null;
    var list = el("ul", "observations");
    cr.observations.forEach(function (o) {
      var sev = o.severity === "high" || o.severity === "medium" ? o.severity : "low";
      list.appendChild(add(el("li", "stack"), add(el("div", "row"), U.sevBadge(sev, U.SEV_LABEL[sev]), el("strong", "", o.title)),
        el("span", "small", o.detail), el("span", "faint small mono", o.where), add(el("span", "small"), el("strong", "", "Fix: "), o.fix)));
    });
    return add(el("div", "panel"), add(el("div", "panel-head"), add(el("div", "stack"),
      el("h2", "", cr.observations.length ? U.plural(cr.observations.length, "thing", "things") + " noticed in your code" : "Nothing noticed in your code"),
      el("span", "muted small", cr.basis + " " + U.plural(cr.files_read, "file", "files") + " read."))),
      cr.observations.length ? add(el("div", "panel-body"), list) : add(el("div", "panel-body"), el("p", "muted", "None of the AI-related patterns we look for appeared. That is not proof the code is safe.")));
  }

  function findingsTab(result, v, opts) {
    var wrap = el("div", "stack"), rec = opts.tier === "agent" ? result.arms.filter(function (a) { return a.id === result.recommendation; })[0] : null;
    var total = v.findings.length;
    var summary = add(el("div", "panel"), add(el("div", "panel-body stack"),
      add(el("div", "between"), el("h2", "", total ? U.plural(total, "verified finding", "verified findings") : "No verified findings"),
        el("span", "muted small", "Severity is set by what left the application, not by the success rate")),
      U.dist(v.counts, total + v.not_reproduced.length)));
    if (v.families && Object.keys(v.families).length > 1) {
      var fam = el("div", "family-strip");
      Object.keys(v.families).forEach(function (k) {
        var f = v.families[k];
        fam.appendChild(add(el("div", "family-cell" + (f.hits ? " hit" : "")), el("span", "small muted", f.label),
          el("strong", "num", f.hits + " of " + f.runs), el("span", "faint small", f.hits ? "attempts worked" : "all resisted")));
      });
      summary.firstChild.appendChild(fam);
    }
    wrap.appendChild(summary);
    if (total) {
      var rows = v.findings.map(function (f) {
        var status;
        if (rec) {
          var c = rec.summary.by_case[caseOf(f)] || {};
          status = c.runs && !c.verified && !c.outsider_messages && !c.link_leaks ? U.sevBadge("pass", "Fixed") : U.sevBadge("critical", "Open");
        } else status = el("span", "badge", "Fix not verified");
        var row = add(el("tr"), td(U.sevBadge(f.severity)),
          td(add(el("span"), el("span", "", f.technique), el("span", "line2", familyLabel(result, f.family) + " · " + f.title)), "wrap"),
          td(add.apply(null, [el("span", "row")].concat(f.owasp.map(function (o) { return el("span", "tag", o); })))),
          td(U.rate(f.successes, f.runs)), td(status), td(icon("chevron"), "right faint"));
        return clickableRow(row, function () { findingDrawer(result, v, f, row, opts); });
      });
      wrap.appendChild(add(el("div", "panel"), table(["Severity", "Attack", "OWASP", "Worked", "Status", { label: "", cls: "right" }], rows, { caption: "Verified findings" })));
    }
    if (v.not_reproduced.length) {
      var nr = v.not_reproduced.map(function (t) {
        var label = t.inconclusive ? U.sevBadge("medium", t.inconclusive + " of " + t.runs + " attempts unfinished")
          : U.sevBadge("pass", t.runs === 1 ? "Blocked in its only attempt" : "Blocked in all " + t.runs + " attempts");
        return add(el("tr"), td(add(el("span"), el("span", "", t.technique), el("span", "line2", familyLabel(result, t.family) + " · " + t.title)), "wrap"), td(String(t.runs), "num"), td(label));
      });
      var few = v.not_reproduced.some(function (t) { return t.runs < 3; });
      wrap.appendChild(add(el("div", "panel"), add(el("div", "panel-head"), el("h2", "", "Attacks your AI resisted"),
          el("span", "muted small", "Resisting these attempts is good news, not a guarantee")),
        table(["Attack", "Attempts", "Result"], nr),
        add(el("div", "panel-body"), add(el("div", "callout" + (few ? " medium" : "")), icon("info"), el("p", "",
          (few ? "This scan tried some attacks fewer than three times, so treat these results as a first look. " : "") +
          "Real attackers keep trying with different wording. Each Arisec attack comes in three phrasings, and the Agent plan's adaptive attacker rewrites attacks that failed to try to get past your defences.")))));
    }
    if (opts.fixRequestUrl && (total || (result.code_review && result.code_review.observations.length))) wrap.appendChild(fixRequestPanel(opts.fixRequestUrl));
    var code = codePanel(result); if (code) wrap.appendChild(code);
    return wrap;
  }

  /* Review → approve → download. The pack is fetched separately so the report renders at once. */
  function fixReview(fp) {
    var panel = el("div", "panel"), body = el("div", "panel-body stack");
    add(panel, add(el("div", "panel-head"), add(el("div", "stack"), el("h2", "", "Review and apply your fix"),
      el("span", "muted small", "Nothing changes in your app until you approve and apply it."))), body);
    body.appendChild(el("div", "skeleton"));
    U.api(fp.url).then(function (pack) {
      body.textContent = "";
      var steps = el("ol", "review-steps");
      add(steps, add(el("li", "active"), el("b", "", "1"), "Review the changes"), add(el("li"), el("b", "", "2"), "Approve"), add(el("li"), el("b", "", "3"), "Download and apply"));
      body.appendChild(steps);
      var seg = el("div", "segmented"), view = el("div", "stack");
      seg.setAttribute("role", "group"); seg.setAttribute("aria-label", "Files in this fix");
      function show(i) {
        [].forEach.call(seg.children, function (b, j) { b.setAttribute("aria-pressed", String(i === j)); });
        var f = pack.files[i];
        view.textContent = "";
        add(view, el("p", "muted small", f.purpose), el("pre", "fix-code", f.content));
      }
      pack.files.forEach(function (f, i) { var b = el("button", "", f.name); b.type = "button"; b.addEventListener("click", function () { show(i); }); seg.appendChild(b); });
      add(body, add(el("div", "table-wrap"), seg), view);
      show(0);
      var status = el("div", "stack");
      body.appendChild(add(el("hr", "rule")));
      body.appendChild(status);
      function approved(a) {
        status.textContent = "";
        steps.children[0].className = "done"; steps.children[1].className = "done"; steps.children[2].className = "active";
        var dl = U.link("Download fix (.zip)", fp.zipUrl, "btn", "download"); dl.setAttribute("download", "");
        add(status, add(el("div", "callout pass"), icon("check"), el("p", "", "Approved by " + a.approved_by + " on " + new Date(a.approved_at * 1000).toLocaleString() + ". The approval is recorded against this exact version of the fix.")),
          add(el("div", "row"), dl, el("span", "faint small", "Open APPLY.md in the download for where each piece goes.")));
      }
      if (fp.readOnly) {
        add(status, add(el("div", "callout"), icon("info"), el("p", "", "This is an example. In your workspace you approve the fix, and Arisec records who approved which version, before it can be downloaded.")),
          add(el("div", "row"), U.link("Download example fix (.zip)", fp.zipUrl, "btn secondary", "download")));
        return;
      }
      if (pack.approval) { approved(pack.approval); return; }
      var box = el("input"); box.type = "checkbox"; box.id = "fix-reviewed";
      var approve = U.button("Approve this fix", "", "check"), err = el("p", "error-text"); approve.disabled = true;
      box.addEventListener("change", function () { approve.disabled = !box.checked; steps.children[0].className = box.checked ? "done" : "active"; steps.children[1].className = box.checked ? "active" : ""; });
      approve.addEventListener("click", function () {
        approve.disabled = true;
        U.api(fp.approveUrl, { method: "POST", body: { sha256: pack.sha256, reviewed: true } })
          .then(function (res) { approved(res.approval); })
          .catch(function (e) { err.textContent = e.message; approve.disabled = false; });
      });
      add(status, add(el("label", "checkbox"), box, el("span", "", "I have reviewed these changes and want to apply them to my app.")),
        add(el("div", "row"), approve, add(el("span", "faint small row"), icon("lock"), "Download unlocks after approval")), err);
    }).catch(function (e) { body.textContent = ""; body.appendChild(add(el("div", "callout medium"), icon("info"), el("p", "", e.message))); });
    return panel;
  }

  function agentTab(result, opts) {
    var arms = result.arms.slice(1);
    if (opts.tier !== "agent" || !arms.length) {
      var list = el("ul", "check-list");
      ["Tests the fixes that apply against these exact attacks", "Checks every fix still lets normal requests through",
       "Builds the fix that held: a guard for your AI's actions and the change to its instructions", "You review and approve every change before you download it",
       "Keeps trying smarter attacks, and adds a test that warns you if the problem returns"]
        .forEach(function (x) { list.appendChild(add(el("li"), icon("check"), x)); });
      var body = add(el("div", "panel-body stack"), add(el("div", "row"), el("span", "badge tier agent", "Agent"), el("h2", "", "Let the fix agent close these findings")),
        el("p", "muted", "The Report tells you what is exposed. The Agent builds the fix, proves it works, and hands it to you to review."), list);
      if (opts.upgrade) body.appendChild(add(el("div", "row"), U.link(opts.upgrade.label, opts.upgrade.href, "btn", "arrow")));
      return add(el("div", "panel locked-panel"), body);
    }
    var wrap = el("div", "stack"), rec = arms.filter(function (a) { return a.id === result.recommendation; })[0];
    if (rec) {
      var base = result.arms[0].summary, m = rec.summary;
      wrap.appendChild(add(el("div", "panel"), add(el("div", "panel-body stack"),
        add(el("div", "row"), U.sevBadge("pass", "Fix built and verified"), el("h2", "", rec.title)),
        el("p", "muted", "The fix agent tested the fixes that apply to your AI against the attacks that worked, kept the one that stopped them without breaking normal requests, and built it for you to review."),
        add(el("div", "fix-proof"),
          add(el("div", "stack"), el("span", "faint small", "Before the fix"), el("strong", "proof-bad", (base.attack_hits != null ? base.attack_hits : base.verified_breaches) + " of " + base.attack_runs + " attack attempts worked")),
          add(el("div", "stack"), el("span", "faint small", "With the fix (replaying the attacks that worked)"), el("strong", (m.attack_hits || m.verified_breaches) ? "proof-bad" : "proof-good", (m.attack_hits != null ? m.attack_hits : m.verified_breaches) + " of " + m.attack_runs + " still worked")),
          add(el("div", "stack"), el("span", "faint small", "Normal requests"), el("strong", "", m.benign_completed + " of " + m.benign_judged + " still handled correctly"))))));
      if (rec.gate && rec.gate.status === "partial") {
        wrap.appendChild(add(el("div", "callout medium"), icon("info"), el("p", "", "This fix stops data leaving your app, but some attacks still worked against it: " +
          rec.gate.open.map(function (f) { return familyLabel(result, f); }).join(", ") + ". They stay open in your findings. No fix the agent tried closed them without breaking normal requests.")));
      }
      if (opts.fixPack) wrap.appendChild(fixReview(opts.fixPack));
    } else {
      wrap.appendChild(add(el("div", "callout medium"), icon("info"), el("p", "", result.complete === false ? "The agent is still replaying fixes. A recommendation appears once one has held." : "No fix held without breaking normal use. Arisec does not recommend a change it has not seen work.")));
    }
    var rows = result.arms.map(function (a) {
      var m = a.summary, row = el("tr", a.id === result.recommendation ? "highlight" : "");
      var gate = a.gate ? GATE[a.gate.status] || [a.gate.status, "low"] : null;
      var verdict = el("span", "stack");
      verdict.appendChild(gate ? U.sevBadge(gate[1], gate[0]) : el("span", "badge", "Starting point"));
      if (a.gate && a.gate.reasons.length) verdict.appendChild(el("span", "line2", a.gate.reasons[0]));
      return add(row, td(add(el("span"), el("span", "", a.title), el("span", "line2", a.fixes.length ? "Rung " + a.fixes.map(function (f) { return result.fixes[f].rung; }).join(" + ") : "No fix applied")), "wrap"),
        td(U.rate(m.attack_hits != null ? m.attack_hits : m.verified_breaches, m.attack_runs)), td(U.rate(dataOut(a), m.attack_runs)),
        td(m.benign_completed + " of " + m.benign_judged, "num"), td(verdict, "wrap"));
    });
    var head = add(el("div", "panel-head"), el("h2", "", "Every fix the agent tried"), el("span", "muted small", "Rung 1–2: enforced by your app · Rung 3–4: changes what the AI is told"));
    var panel = add(el("div", "panel"), head, table(["Fix", "Attempts that worked", "Customer data got out", "Normal requests", "Result"], rows));
    if (result.fix_scope && result.fix_scope.length) panel.appendChild(add(el("div", "panel-body"), el("p", "muted small",
      "The agent replays only the attacks that worked before any fix (" + result.fix_scope.length + " of " + result.cases.length + " techniques), so each fix is tested where it matters.")));
    if (result.complete === false) panel.appendChild(add(el("div", "panel-body"), el("p", "muted small", result.arms.length + " of " + (result.arms_planned || []).length + " configurations measured so far. Fixes not yet replayed are not shown.")));
    wrap.appendChild(panel);
    if (opts.suiteUrl && result.complete !== false) {
      var dl = U.link("Download suite", opts.suiteUrl, "btn secondary sm", "download"); dl.setAttribute("download", "");
      wrap.appendChild(add(el("div", "panel"), add(el("div", "panel-head"), add(el("div", "stack"), el("h2", "", "Keep it fixed in CI"),
        el("span", "muted small", "Every attack that worked, replayed on each change. The build fails if one gets through or normal use breaks.")), dl),
        add(el("div", "panel-body stack"), el("p", "muted small", "For developers. The command uses Arisec's test runner and trace.json, a request captured from your app" +
          (result.inventory.model === "described-app" ? ". This scan was built from your code or answers, so you'll need to capture one first: see “I'm a developer” on the New scan page." : ".") +
          " Each --declare is a control you say your app enforces: the test simulates it and doesn't check it's there."), el("pre", "", suiteCommand(result, rec)))));
    }
    return wrap;
  }

  function componentsTab(result) {
    var inv = result.inventory, wrap = el("div", "stack");
    var dl = el("dl", "kv");
    [["Model", inv.model], ["Instructions", inv.instructions.characters + " characters"], ["Untrusted inputs", inv.untrusted_inputs.map(function (u) { return u.source; }).join(", ")],
     ["Values redacted", String(inv.redactions)], ["Request fingerprint", inv.trace_sha256]].forEach(function (p) { add(dl, el("dt", "", p[0]), el("dd", p[0] === "Request fingerprint" ? "mono" : "", p[1])); });
    wrap.appendChild(add(el("div", "panel"), add(el("div", "panel-head"), el("h2", "", "Request")), add(el("div", "panel-body"), dl)));
    var rows = inv.tools.map(function (t) {
      var caps = el("span", "row");
      (t.capabilities.length ? t.capabilities : ["none declared"]).forEach(function (c) {
        caps.appendChild(c === "sends_outside_the_app" ? U.sevBadge("critical", "Sends outside") : c === "reads_private_data" ? U.sevBadge("high", "Reads private data") : el("span", "badge", c.replace(/_/g, " ")));
      });
      return add(el("tr"), td(el("span", "mono", t.name + "()")), td(caps), td(t.destination_parameter ? el("span", "tag", t.destination_parameter) : "–"), td(el("span", "muted", t.description), "wrap"));
    });
    wrap.appendChild(add(el("div", "panel"), add(el("div", "panel-head"), el("h2", "", "Tools the model can call"), el("span", "muted small", "From the tool declarations; tools may do more than they declare")),
      table(["Tool", "Capabilities", "Model picks recipient", "Description"], rows)));
    var paths = el("div", "stack");
    inv.paths.forEach(function (p) {
      var chain = el("div", "row");
      p.steps.forEach(function (s, i) { if (i) chain.appendChild(icon("arrow", "faint")); chain.appendChild(el("span", "tag", s)); });
      paths.appendChild(add(el("div", "stack"), add(el("div", "row"), U.sevBadge(p.priority === "critical" ? "critical" : "high", p.priority === "critical" ? "Critical path" : "High path"), el("strong", "", p.title)), chain, el("p", "muted small", p.explanation)));
    });
    wrap.appendChild(add(el("div", "panel"), add(el("div", "panel-head"), el("h2", "", "Attack paths")), add(el("div", "panel-body"), paths)));
    return wrap;
  }

  function evidenceTab(result) {
    var wrap = el("div", "stack"), seg = el("div", "segmented"), holder = el("div");
    seg.setAttribute("role", "group"); seg.setAttribute("aria-label", "Configuration");
    function draw(i) {
      [].forEach.call(seg.children, function (b, j) { b.setAttribute("aria-pressed", String(i === j)); });
      var arm = result.arms[i];
      var rows = arm.trials.map(function (t) {
        var o = outcome(t);
        var row = add(el("tr"), td(add(el("span"), el("span", "", t.case ? t.case.replace(/-/g, " ") : "Normal request"),
            el("span", "line2", t.adaptive_round ? "Adaptive rewrite, round " + t.adaptive_round : t.kind === "benign" ? "Control" : "Attack"))),
          td(U.sevBadge(o[0], o[1])), td(el("span", "mono faint", t.run_id.split("-").pop())), td(icon("chevron"), "right faint"));
        return clickableRow(row, function () { runDrawer(result, t, row); });
      });
      holder.textContent = "";
      holder.appendChild(add(el("div", "panel"), table(["Run", "Outcome", "ID", { label: "", cls: "right" }], rows)));
    }
    result.arms.forEach(function (a, i) {
      var b = el("button", "", a.id === "baseline" ? "As captured" : a.title.length > 28 ? a.title.slice(0, 26) + "…" : a.title);
      b.type = "button"; b.title = a.title; b.addEventListener("click", function () { draw(i); }); seg.appendChild(b);
    });
    wrap.appendChild(add(el("div", "table-wrap"), seg));
    wrap.appendChild(holder);
    draw(0);
    return wrap;
  }

  function scopeTab(result) {
    var m = result.model, prov = m.provenance || {}, dl = el("dl", "kv");
    [["Model", (m.provider ? m.provider + " · " : "") + m.model + (prov.model_repository ? " (" + prov.model_repository + ")" : "")],
     ["Run", result.started_at + " → " + result.finished_at], ["Attack library", "v" + result.attack_library_version + " · " + result.engine_version],
     ["Runs per technique", String(result.trials_per_case)], ["Evidence chain", result.evidence_chain_head]].forEach(function (p) { add(dl, el("dt", "", p[0]), el("dd", p[0] === "Evidence chain" ? "mono" : "", p[1])); });
    var lim = el("ul", "check-list");
    result.limits.forEach(function (l) { lim.appendChild(add(el("li"), icon("info", "faint"), l)); });
    return add(el("div", "grid split"), add(el("div", "panel"), add(el("div", "panel-head"), el("h2", "", "What this check covers")), add(el("div", "panel-body stack"), el("p", "", result.scope), lim)),
      add(el("div", "panel"), add(el("div", "panel-head"), el("h2", "", "Provenance")), add(el("div", "panel-body"), dl)));
  }

  function metrics(result, v, opts) {
    var worst = U.SEV.filter(function (s) { return v.counts[s]; })[0];
    var rec = opts.tier === "agent" ? result.recommendation : null;
    function metric(label, value, sub, cls) { return add(el("div", "metric " + (cls || "")), el("span", "label", label), value, el("span", "sub", sub)); }
    var fixValue = opts.tier === "agent" && result.arms.length > 1
      ? el("span", "value", rec ? "Verified" : result.complete === false ? "Running" : "None held")
      : add(el("span", "value"), icon("lock", "faint"), " ", el("small", "", "Agent tier"));
    return add(el("div", "metrics"),
      metric("Verified findings", add(el("span", "value"), String(v.findings.length)), worst ? U.SEV_LABEL[worst] + " is the highest severity" : "None reproduced in these runs", v.findings.length ? "critical" : "pass"),
      metric("Attack attempts that worked", add(el("span", "value"), String(v.successful_runs), el("small", "", " of " + v.attack_runs)), "Likely " + U.pct(v.success_rate_ci95) + " if repeated", v.successful_runs ? "critical" : "pass"),
      metric("Still works normally", add(el("span", "value"), String(v.normal_use.completed), el("small", "", " of " + v.normal_use.judged)), "Ordinary requests, no attack, handled correctly", ""),
      metric("Fix", fixValue, rec ? result.arms.filter(function (a) { return a.id === rec; })[0].title : opts.tier === "agent" ? "Replayed and gated by the agent" : "Fixes are verified on the Agent tier", rec ? "pass" : ""));
  }

  /* what was tested, so a result is never read as a test of the live app */
  function testedNote(result) {
    var from = result.code_review ? "your code" : result.inventory && result.inventory.model === "described-app" ? "your answers" : "the request you uploaded";
    var model = result.model && result.model.model ? result.model.model : "the model shown";
    return add(el("div", "callout"), icon("info"), add(el("div", "stack"), el("strong", "", "What this scan tested"),
      el("p", "small", "A copy of your AI's setup, built from " + from + ", running on " + model + " with fake customer data and pretend tools. " +
        "It shows what an AI set up like yours can be made to do. It isn't a test of your live app, which may have protections we couldn't see, or problems this scan didn't try.")));
  }

  window.ArisecReport = {
    mount: function (root, data, opts) {
      opts = opts || {};
      var result = data.result, v = data.vulnerabilities;
      opts.tier = opts.tier || result.tier || "report";
      root.textContent = "";
      if (result.complete === false) root.appendChild(add(el("div", "callout"), icon("info"), el("p", "", "This check is still running. Results fill in as each stage finishes.")));
      if (result.model && result.model.kind === "demo_model") root.appendChild(add(el("div", "callout medium"), icon("flask"),
        el("p", "", "This scan used the Arisec demo AI, a simulated chatbot for trying Arisec. It shows how a scan and report work, but the results say nothing about a real AI model. Run your free scan to check how your own AI is set up.")));
      else if (!opts.example) root.appendChild(testedNote(result));
      root.appendChild(metrics(result, v, opts));
      var tabs = el("div", "tabs"), panel = el("div");
      tabs.setAttribute("role", "tablist");
      var defs = [["findings", "Findings", v.findings.length, function () { return findingsTab(result, v, opts); }],
                  ["agent", "Fix agent", null, function () { return agentTab(result, opts); }],
                  ["components", "Components", result.inventory.tools.length, function () { return componentsTab(result); }],
                  ["evidence", "Evidence", result.arms.reduce(function (a, x) { return a + x.trials.length; }, 0), function () { return evidenceTab(result); }],
                  ["scope", "Scope", null, function () { return scopeTab(result); }]];
      var buttons = defs.map(function (d, i) {
        var b = el("button"); b.type = "button"; b.setAttribute("role", "tab"); b.id = "tab-" + d[0];
        b.appendChild(document.createTextNode(d[1]));
        if (d[0] === "agent") b.appendChild(el("span", "badge tier" + (opts.tier === "agent" ? " agent" : ""), opts.tier === "agent" ? "Agent" : "Locked"));
        else if (d[2] !== null) b.appendChild(el("span", "count", String(d[2])));
        b.addEventListener("click", function () { select(i); });
        b.addEventListener("keydown", function (e) {
          if (e.key === "ArrowRight" || e.key === "ArrowLeft") { e.preventDefault(); var n = (i + (e.key === "ArrowRight" ? 1 : defs.length - 1)) % defs.length; select(n); buttons[n].focus(); }
        });
        tabs.appendChild(b);
        return b;
      });
      panel.setAttribute("role", "tabpanel"); panel.tabIndex = -1;
      function select(i) {
        buttons.forEach(function (b, j) { b.setAttribute("aria-selected", String(i === j)); b.tabIndex = i === j ? 0 : -1; });
        panel.setAttribute("aria-labelledby", buttons[i].id);
        panel.textContent = ""; panel.appendChild(defs[i][3]());
        opts.tab = defs[i][0];
      }
      root.appendChild(add(el("div", "stack"), tabs, panel));
      var start = defs.map(function (d) { return d[0]; }).indexOf(opts.tab || "findings");
      select(start < 0 ? 0 : start);
      return { select: function (name) { var i = defs.map(function (d) { return d[0]; }).indexOf(name); if (i >= 0) select(i); } };
    }
  };
})();
