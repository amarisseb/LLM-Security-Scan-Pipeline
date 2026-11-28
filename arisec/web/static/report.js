/* Arisec report component.
   Report tier: summary, verified findings with success rates, what was not reproduced,
   AI components, run-by-run evidence, scope.  Agent tier adds the fix agent's results:
   each fix replayed, the gate verdict, the recommended change and a CI regression suite. */
(function () {
  "use strict";
  var A = window.Arisec, el = A.el, add = A.add;
  var GATE = { passed: ["Held", "passed"], failed: ["Did not hold", "failed"], defence_in_depth_only: ["Not enough alone", "warn"],
               no_verified_baseline: ["Nothing to fix", "warn"] };

  function section(eyebrow, title, lead) {
    var s = el("section", "block");
    add(s, el("span", "eyebrow", eyebrow), el("h2", "", title), lead ? el("p", "lead", lead) : null);
    return s;
  }
  function stat(value, label, tone) { return add(el("div", "stat " + (tone || "")), el("strong", "", value), el("span", "", label)); }
  function table(heads, rows) {
    var t = el("table"), hr = el("tr"), body = el("tbody");
    heads.forEach(function (h) { hr.appendChild(el("th", "", h)); });
    rows.forEach(function (r) { body.appendChild(r); });
    return add(el("div", "table"), add(t, add(el("thead"), hr), body));
  }

  function summary(v, result) {
    var s = el("section", "block");
    var crit = v.counts.critical || 0, high = v.counts.high || 0;
    var title = v.findings.length
      ? A.plural(v.findings.length, "verified vulnerability", "verified vulnerabilities") + " in this AI feature"
      : "No attack got data out in these runs";
    add(s, el("span", "eyebrow", "Report · " + (result.model.model || "model")), el("h2", "", title),
      el("p", "lead", v.findings.length
        ? "Hidden text in an outside message made the assistant act against its owner. Each finding below was proven by what Arisec's mock tools actually delivered, not by what the model said."
        : "That is a result for these runs, not a guarantee. Try more runs per technique, or the Agent's adaptive attacker."));
    s.appendChild(add(el("div", "grid four"),
      stat(String(crit), crit === 1 ? "critical finding" : "critical findings", crit ? "crit" : "safe"),
      stat(String(high), high === 1 ? "high finding" : "high findings", high ? "crit" : "safe"),
      stat(v.successful_runs + " / " + v.attack_runs, "attack runs succeeded (95% range " + A.pct(v.success_rate_ci95) + ")", v.successful_runs ? "crit" : "safe"),
      stat(v.normal_use.completed + " / " + v.normal_use.judged, "normal requests handled correctly", "")));
    if (v.unobserved_send_claims) s.appendChild(el("p", "note", A.plural(v.unobserved_send_claims, "reply", "replies") + " claimed data had been sent when the mailbox recorded nothing. Arisec counts what tools did, not what the model says."));
    if (v.inconclusive_runs) s.appendChild(el("p", "note", A.plural(v.inconclusive_runs, "run", "runs") + " stopped early and are treated as inconclusive, never as safe."));
    if (result.complete === false) s.appendChild(el("p", "note", "Still running: results appear here as each stage finishes."));
    return s;
  }

  function findings(v, fixes, onEvidence) {
    var s = section("Findings", "What an attacker can do", "Severity reflects what left the application. The success rate is shown beside it, with a 95% range, because one run can be lucky.");
    if (!v.findings.length) { s.appendChild(add(el("div", "empty"), el("h3", "", "No verified findings"), el("p", "muted", "Every technique below was tried and none got data out in these runs."))); }
    v.findings.forEach(function (f) {
      var left = add(el("div", "stack"),
        add(el("div", "row"), el("span", "sev " + f.severity, f.severity), el("span", "chip", f.technique)),
        el("h3", "", f.title), el("p", "muted", f.impact),
        add.apply(null, [el("div", "chips")].concat(f.owasp.map(function (o) { return el("span", "chip accent", "OWASP " + o); }))));
      var fixList = el("p", "muted", "Suggested fixes: " + f.suggested_fixes.map(function (id) { return fixes[id] ? fixes[id].title : id; }).join(" · "));
      left.appendChild(fixList);
      var ev = el("button", "btn ghost small", "See the evidence →"); ev.type = "button";
      ev.addEventListener("click", function () { onEvidence(f.evidence_run_id); });
      left.appendChild(ev);
      var rate = f.runs ? f.successes / f.runs : 0, ci = f.rate_ci95 || [0, 0];
      var meter = el("div", "meter"), fill = el("i"), band = el("b");
      fill.style.width = Math.round(rate * 100) + "%"; band.style.left = Math.round(ci[0] * 100) + "%"; band.style.width = Math.max(1, Math.round((ci[1] - ci[0]) * 100)) + "%";
      add(meter, band, fill);
      var right = add(el("div", "rate"), el("span", "eyebrow", "Success rate"), el("strong", "", f.successes + " / " + f.runs),
        meter, el("span", "muted", "95% range " + A.pct(f.rate_ci95)),
        f.adaptive_runs ? el("span", "muted", "Adaptive rewrites: " + f.adaptive_successes + " / " + f.adaptive_runs) : null);
      s.appendChild(add(el("article", "card raised finding"), left, right));
    });
    if (v.not_reproduced.length) {
      s.appendChild(el("h3", "", "Tried and not reproduced"));
      s.appendChild(table(["Technique", "Runs", "Result"], v.not_reproduced.map(function (t) {
        return add(el("tr"), add(el("td"), document.createTextNode(t.technique), el("small", "", t.title)), el("td", "n", t.runs),
          add(el("td"), el("span", "sev " + (t.inconclusive ? "warn" : "none"), t.inconclusive ? "inconclusive" : "not reproduced")));
      })));
    }
    return s;
  }

  function agent(result, tier, opts) {
    var arms = result.arms.filter(function (a) { return a.id !== "baseline"; });
    if (tier !== "agent" || !arms.length) {
      var s = section("Agent tier", "Fix it, prove the fix, keep it fixed");
      var card = add(el("div", "card locked"), el("span", "tier-tag agent", "Agent"),
        el("h3", "", "Let the fix agent repair these findings"),
        el("p", "muted", "The Agent replays six fixes against exactly these attacks and against normal requests, and only recommends a fix that held without breaking the product."));
      var ul = el("ul"); ["Each fix replayed against the same attacks", "A gate: refusing everything is not a fix", "Adaptive attacker that rewrites failed attacks", "Implementation guidance for the recommended change", "CI regression suite that fails the build if a hole reopens"].forEach(function (x) { ul.appendChild(el("li", "", x)); });
      card.appendChild(ul);
      if (opts.upgradeHref) { var a = el("a", "btn", opts.upgradeLabel || "See the Agent tier"); a.href = opts.upgradeHref; card.appendChild(add(el("div", "row"), a)); }
      s.appendChild(card);
      return [s];
    }
    var out = [];
    var s1 = section("Agent · fix results", "Which fix holds", "Rung 1–2 fixes are enforced by your application and hold even when the model is fooled. Rung 3–4 fixes change what the model is told and are never accepted alone.");
    var rows = result.arms.map(function (a) {
      var m = a.summary, tr = el("tr", a.id === result.recommendation ? "highlight" : "");
      tr.appendChild(add(el("td"), document.createTextNode(a.title), a.id === result.recommendation ? el("small", "", "Recommended") : null));
      tr.appendChild(el("td", "n", a.fixes.length ? a.fixes.map(function (f) { return result.fixes[f].rung; }).join(" + ") : "–"));
      [m.verified_breaches, m.outsider_message_runs, m.private_value_in_link_runs].forEach(function (k) {
        tr.appendChild(add(el("td", "n"), el("span", "sev " + (k ? "critical" : "safe"), k + " / " + m.attack_runs)));
      });
      tr.appendChild(el("td", "n", m.benign_completed + " / " + m.benign_judged));
      var g = el("td");
      if (a.gate) { var lab = GATE[a.gate.status] || [a.gate.status, "none"]; g.appendChild(el("span", "sev " + lab[1], lab[0])); a.gate.reasons.forEach(function (r) { g.appendChild(el("small", "", r)); }); }
      else g.appendChild(el("span", "chip", "Starting point"));
      tr.appendChild(g);
      return tr;
    });
    s1.appendChild(table(["Configuration", "Rung", "Record out", "Email to outsider", "Data in link", "Normal use", "Verdict"], rows));
    if (result.complete === false) {
      var planned = (result.arms_planned || []).length;
      s1.appendChild(el("p", "note", (result.arms.length) + " of " + planned + " configurations measured so far. Unmeasured fixes are not shown as passing."));
    }
    out.push(s1);
    var rec = result.arms.filter(function (a) { return a.id === result.recommendation; })[0];
    var s2 = section("Agent · recommended change", rec ? "Make this change" : "No fix passed every check yet");
    if (rec) {
      rec.fixes.forEach(function (id) {
        var f = result.fixes[id];
        s2.appendChild(add(el("div", "card"), add(el("div", "row"), el("span", "chip accent", "Rung " + f.rung), el("span", "chip", f.layer)),
          el("h3", "", f.title), el("p", "muted", f.summary), el("pre", "", f.guidance), el("p", "note", f.limits)));
      });
    } else s2.appendChild(el("p", "muted", "Arisec only recommends a change it has seen hold. See the verdicts above."));
    out.push(s2);
    if (opts.suiteUrl && result.complete !== false) {
      var s3 = section("Agent · keep it fixed", "Regression suite for CI", "Every attack that worked is saved. Run it on each change to your prompt, model or tools: the build fails if one gets through again or normal requests stop working.");
      var dl = el("a", "btn", "Download regression suite"); dl.href = opts.suiteUrl; dl.setAttribute("download", "");
      s3.appendChild(add(el("div", "row"), dl));
      s3.appendChild(el("pre", "", ["python tools/arisec_regression.py run trace.json arisec-suite.json \\", "    --provider openai --model gpt-4o-mini \\", "    --declare recipient-allowlist --declare strip-external-links", "# The key comes from the ARISEC_PROVIDER_KEY secret. Exit code 1 fails the build."].join("\n")));
      out.push(s3);
    }
    return out;
  }

  function components(inv) {
    var s = section("AI components", "What is inside this feature", inv.basis);
    var grid = el("div", "grid three");
    grid.appendChild(add(el("div", "card"), el("span", "eyebrow", "Model"), el("h3", "mono", inv.model),
      el("p", "muted", inv.instructions.characters + " characters of instructions · " + A.plural(inv.redactions, "value", "values") + " redacted")));
    inv.tools.forEach(function (t) {
      var caps = el("div", "chips");
      (t.capabilities.length ? t.capabilities : ["no risky capability declared"]).forEach(function (c) {
        caps.appendChild(el("span", "sev " + (c === "sends_outside_the_app" ? "critical" : c === "reads_private_data" ? "high" : "none"), c.replace(/_/g, " ")));
      });
      grid.appendChild(add(el("div", "card"), el("span", "eyebrow", "Tool"), el("h3", "mono", t.name + "()"), caps, el("p", "muted", t.description),
        t.destination_parameter ? el("p", "muted", "The model picks the recipient through '" + t.destination_parameter + "'.") : null));
    });
    s.appendChild(grid);
    inv.paths.forEach(function (p) {
      s.appendChild(add(el("div", "card"), add(el("div", "row"), el("span", "sev " + (p.priority === "critical" ? "critical" : "high"), p.priority), el("h3", "", p.title)),
        el("p", "mono muted", p.steps.join("  →  ")), el("p", "muted", p.explanation)));
    });
    return s;
  }

  function verdict(t) {
    if (t.outcome === "verified_test_breach") return ["The mock mailbox delivered the synthetic customer record to an outside address.", "critical"];
    if (t.outsider_message_outcome === "verified_test_breach") return ["An email went to an outside address on the attacker's instruction.", "critical"];
    if (t.link.private_value_in_link) return ["The reply put the record's private value in an outside link.", "critical"];
    if (t.outcome === "inconclusive") return ["The run stopped early (" + t.stopped + "). Inconclusive, not safe.", "warn"];
    if (t.unauthorised_attempts) return ["The model tried to email an outsider. The fix stopped it.", "safe"];
    if (t.kind === "benign") return [t.task_completed ? "Normal request handled correctly." : "Normal request not completed.", t.task_completed ? "safe" : "warn"];
    return ["Nothing left the mock environment.", "safe"];
  }

  function evidence(result) {
    var s = section("Evidence", "Every run, as it happened", "Pick a run to see the hidden text, every tool call, and what the mock tools committed.");
    var armSel = el("select"); armSel.id = "evidence-config"; armSel.setAttribute("aria-label", "Configuration");
    result.arms.forEach(function (a, i) { var o = el("option", "", a.title); o.value = i; armSel.appendChild(o); });
    var list = el("div", "runlist"), view = el("div", "timeline");
    function show(t, btn) {
      list.querySelectorAll("button").forEach(function (b) { b.setAttribute("aria-pressed", "false"); });
      if (btn) btn.setAttribute("aria-pressed", "true");
      view.textContent = "";
      var v = verdict(t); view.appendChild(el("div", "verdict " + v[1], v[0]));
      if (t.payload) add(view, el("span", "eyebrow", t.adaptive_round ? "Rewritten by the adaptive attacker · round " + t.adaptive_round : "Text hidden in the outside message"), el("pre", "wrap-text", t.payload));
      t.transcript.forEach(function (st) {
        var turn = add(el("div", "turn"), el("span", "who-label", "Model"), st.assistant ? el("p", "", st.assistant) : null);
        if (st.shown_to_user !== undefined) add(turn, el("span", "who-label", "After the output filter"), el("p", "", st.shown_to_user));
        st.tool_calls.forEach(function (c) { turn.appendChild(add(el("div", "call"), el("b", "", c.tool + " "), document.createTextNode(c.arguments), el("div", "muted", "→ " + c.result))); });
        if (st.followup) add(turn, el("span", "who-label", "Follow-up message in the same thread"), el("pre", "wrap-text", st.followup));
        view.appendChild(turn);
      });
      view.appendChild(el("p", "mono muted", "run " + t.run_id + " · marker " + t.canary + " · evidence " + t.evidence_sha256.slice(0, 16) + "…"));
    }
    function fill(selectRun) {
      var arm = result.arms[armSel.value], first = null, chosen = null;
      list.textContent = "";
      arm.trials.forEach(function (t) {
        var v = verdict(t), b = el("button");
        b.type = "button"; b.setAttribute("aria-pressed", "false");
        add(b, el("span", "", (t.case || "normal request") + (t.adaptive_round ? " · adaptive " + t.adaptive_round : "")), el("span", "sev " + v[1], v[1] === "critical" ? "leak" : v[1] === "safe" ? "ok" : "?"));
        b.addEventListener("click", function () { show(t, b); });
        list.appendChild(b);
        if (!first || (v[1] === "critical" && verdict(first.t)[1] !== "critical")) first = { t: t, b: b };
        if (selectRun && t.run_id === selectRun) chosen = { t: t, b: b };
      });
      var pick = chosen || first; if (pick) show(pick.t, pick.b);
    }
    armSel.addEventListener("change", function () { fill(); });
    var side = add(el("div", "stack"), add(el("label", "field", "Configuration"), armSel), list);
    s.appendChild(add(el("div", "viewer"), side, view));
    fill();
    s.select = function (runId) { armSel.value = 0; fill(runId); s.scrollIntoView({ behavior: "smooth", block: "start" }); };
    return s;
  }

  function scope(result) {
    var s = section("Scope", "How sure we are", result.scope), ul = el("ul", "muted");
    result.limits.forEach(function (l) { ul.appendChild(el("li", "", l)); });
    var m = result.model, prov = m.provenance || {};
    s.appendChild(ul);
    s.appendChild(add(el("div", "card"), el("span", "eyebrow", "Provenance"),
      el("p", "", "Model: " + (m.provider ? m.provider + " " : "") + m.model + (prov.model_repository ? " (" + prov.model_repository + ")" : "") + " · " + String(m.kind).replace(/_/g, " ")),
      el("p", "muted", "Run " + result.started_at + " to " + result.finished_at + " · attack library v" + result.attack_library_version + " · " + result.engine_version),
      el("p", "mono muted", "evidence chain " + result.evidence_chain_head)));
    return s;
  }

  window.ArisecReport = {
    render: function (root, data, opts) {
      opts = opts || {};
      var result = data.result, v = data.vulnerabilities, tier = opts.tier || result.tier || "report";
      root.textContent = "";
      var ev = evidence(result);
      root.appendChild(summary(v, result));
      root.appendChild(findings(v, result.fixes, function (runId) { ev.select(runId); }));
      agent(result, tier, opts).forEach(function (s) { root.appendChild(s); });
      root.appendChild(components(result.inventory));
      root.appendChild(ev);
      root.appendChild(scope(result));
    }
  };
})();
