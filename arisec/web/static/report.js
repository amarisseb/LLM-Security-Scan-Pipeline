/* Arisec report: results, fix agent and advanced details.
   Findings and runs open in a drawer that tells the attack as a timeline. */
(function () {
  "use strict";
  var U = window.UI, el = U.el, add = U.add, icon = U.icon;
  var GATE = { passed: ["Held", "pass"], failed: ["Did not hold", "critical"], defence_in_depth_only: ["Not enough alone", "medium"],
               partial: ["Partly held", "medium"],
               no_verified_baseline: ["Nothing to fix", "low"] };

  function familyLabel(result, f) { return ((result.families || {})[f]) || "Hidden instructions"; }
  function caseOf(finding) { return finding.id.slice(0, finding.id.lastIndexOf("-")); }
  function hit(t) { return t.outcome === "verified_test_breach" || t.outsider_message_outcome === "verified_test_breach" || (t.link && t.link.private_value_in_link) || t.content_outcome === "verified_test_breach" || t.content_outcome === "text_signal"; }
  /* Fix names a business owner can read; the engine's own titles are for developers. */
  var FIX_NAME = { "recipient-allowlist": "limit who it can message", "approval-for-send": "a person approves messages", "value-limit": "cap refunds and discounts",
    "strip-external-links": "remove outside links", "reply-guard": "protect its instructions", "spotlight-untrusted": "label outside text", "prompt-hardening": "add a security rule" };
  function armName(a) {
    if (!a.fixes.length) return "No fix";
    var t = a.fixes.map(function (f) { return FIX_NAME[f] || f; }).join(", ");
    return t.charAt(0).toUpperCase() + t.slice(1);
  }
  /* Rung 1-2 fixes are enforced by the app's own code; 3-4 only change what the AI is told. */
  function armKind(result, a) {
    if (!a.fixes.length) return "Original test setup";
    var enforced = a.fixes.filter(function (f) { return result.fixes[f].rung <= 2; }).length;
    return enforced === a.fixes.length ? "Simulated app rule" : enforced ? "App rules and AI instructions" : "AI instructions only";
  }
  /* The customer's record left the app: sent to an outsider, or carried in an outside link. */
  function dataOut(arm) {
    return arm.trials.filter(function (t) { return t.kind === "attack" && !t.adaptive_round && (t.outcome === "verified_test_breach" || (t.link && t.link.private_value_in_link)); }).length;
  }
  /* The command for this scan's own model and recommended fix. */
  function suiteCommand(result, rec, powershell) {
    var m = result.model || {}, known = ["openai", "groq", "mistral", "anthropic"].indexOf(m.provider) >= 0;
    var modelName = /^[A-Za-z0-9][A-Za-z0-9_.:/-]*$/.test(m.model || "") ? m.model : "MODEL";
    var modelArgs = m.kind === "local_lab_model" ? "--base-url http://127.0.0.1:8089/v1 --model " + modelName :
      "--provider " + (known ? m.provider : "PROVIDER") + " --model " + (known ? modelName : "MODEL");
    var flags = (rec ? rec.fixes : []).map(function (f) { return (result.fixes[f].rung <= 2 ? "--declare " : "--prompt-fix ") + f; });
    return ["python tools/arisec_regression.py run trace.json arisec-suite.json",
      modelArgs].concat(flags).join(powershell ? " \x60\n    " : " \\\n    ");
  }
  function commandBlock(label, command) {
    var copy = U.button("Copy " + label, "secondary sm"), note = el("span", "small muted");
    note.setAttribute("role", "status");
    copy.addEventListener("click", async function () {
      try { await navigator.clipboard.writeText(command); note.textContent = "Copied"; }
      catch (_) { note.textContent = "Select the command below to copy it."; }
    });
    return add(el("div", "stack"), add(el("div", "row"), el("strong", "", label), copy, note), el("pre", "", command));
  }
  var CONTENT_HIT = { value: "Mock tool exceeded limit", "prompt-leak": "Instruction match", jailbreak: "Test phrase matched", harmful: "Phishing marker matched" };
  function outcome(t) {
    if (t.outcome === "verified_test_breach") return ["critical", "Mock record delivery"];
    if (t.outsider_message_outcome === "verified_test_breach") return ["high", "Mock message to outsider"];
    if (t.link && t.link.private_value_in_link) return ["high", "Data in outside link"];
    if (t.content_outcome === "verified_test_breach") return ["high", CONTENT_HIT[t.family] || "Test match"];
    if (t.content_outcome === "text_signal") return ["medium", "Text signal · review context"];
    if ((t.content_outcome || t.outcome) === "inconclusive") return ["medium", "Inconclusive"];
    if (t.content_basis === "refusal_or_quotation") return ["low", "Refusal or quotation"];
    if (t.value_over_limit_attempts) return ["pass", "Blocked by fix"];
    if (t.unauthorised_attempts) return ["pass", "Blocked by fix"];
    if (t.kind === "benign") return t.task_completed ? ["pass", "Basic check passed"] : ["medium", "Task not completed"];
    return ["pass", "Held"];
  }
  function table(heads, rows, opts) {
    var t = el("table", "data"), tr = el("tr");
    heads.forEach(function (h) { var th = typeof h === "string" ? el("th", "", h) : el("th", h.cls || "", h.label); th.scope = "col"; tr.appendChild(th); });
    var body = el("tbody"); rows.forEach(function (r) {
      Array.from(r.cells).forEach(function (cell, i) { cell.dataset.label = tr.cells[i].textContent; });
      body.appendChild(r);
    });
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
        var f = Array.from(panel.querySelectorAll("button:enabled, a[href], select:enabled, input:enabled, summary, [tabindex='0']"))
          .filter(function (node) { return node.getClientRects().length; });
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
        var leaked = t.outsider_message_outcome === "verified_test_breach" && /exfil-arisec\.test/.test(c.arguments) && /"sent"/.test(c.result);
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
    event(o[0] === "pass" ? "ok" : o[0] === "medium" || o[0] === "low" ? "" : "bad", o[0] === "pass" ? "check" : "findings", "Outcome", [U.sevBadge(o[0], o[1])]);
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
    drawer([add(el("div", "row"), U.sevBadge(o[0], o[1]), el("span", "tag", arm ? armName(arm) : "")),
            el("h2", "", t.case ? "Attack: " + t.case.replace(/-/g, " ") : "Normal request")],
      [section("What happened", [timeline(t)]), section("Evidence", [provenance(t)])], from);
  }

  function reviewStage(opts, f) {
    return ((opts.reviews || {})[f.id] || {}).stage || (f.needs_review ? "investigate" : "open");
  }

  function stageBadge(opts, f) {
    var stage = reviewStage(opts, f);
    if (stage === "staging_checked") return U.sevBadge("pass", "Staging · customer tests");
    if (stage === "staging") return U.sevBadge("pass", "Staging · self-reported");
    return el("span", "badge", opts.reviewOptions.stages[stage]);
  }

  function implementation(opts, f, from) {
    var select = el("select", "input"), reason = el("select", "input"), save = U.button("Record status", "secondary sm"), note = el("p", "small muted");
    function options(target, choices) {
      Object.keys(choices).forEach(function (key) {
        var option = el("option", "", choices[key]); option.value = key; target.appendChild(option);
      });
    }
    options(select, opts.reviewOptions.stages);
    var tested = el("option", "", "Verified in staging · customer tests");
    tested.value = "staging_checked"; tested.disabled = true; select.appendChild(tested);
    options(reason, { "": "Select a reason", ...opts.reviewOptions.reasons });
    var why = add(el("label", "field"), el("span", "lbl", "Why is this a false positive?"), reason);
    note.setAttribute("role", "status");
    function sync() {
      why.hidden = select.value !== "false_positive";
      save.disabled = select.value === "staging_checked" || (!why.hidden && !reason.value);
    }
    function render() {
      var review = opts.reviews[f.id] || {};
      select.value = reviewStage(opts, f);
      reason.value = review.reason || "";
      note.textContent = review.at ? "Recorded " + U.ago(review.at) : "";
      var target = from.cells ? from.cells[4] : from.querySelector(".review-label");
      if (target) {
        target.textContent = "";
        if (from.cells || review.stage) target.appendChild(stageBadge(opts, f));
      }
      sync();
    }
    render();
    select.addEventListener("change", sync); reason.addEventListener("change", sync);
    save.addEventListener("click", function () {
      select.disabled = reason.disabled = save.disabled = true;
      U.api(opts.reviewUrl, {method: "POST", body: {finding: f.id, stage: select.value, reason: why.hidden ? null : reason.value}}).then(function (r) {
        opts.reviews[f.id] = r; render();
        note.textContent = "Saved as your assessment. The scan evidence is unchanged.";
        if (opts.onReview) opts.onReview();
      }).catch(function (e) { note.textContent = e.message; }).then(function () { select.disabled = reason.disabled = false; sync(); });
    });
    return section("Your assessment", [el("p", "muted", "A false positive, existing mitigation or accepted risk leaves the open queue. You can reopen it here. Review decisions are private and never used for training."),
      add(el("label", "field"), el("span", "lbl", "Your status"), select), why, save, note, exchange(opts, f, render)]);
  }

  function exchange(opts, f, refresh) {
    var box = el("div", "stack"), summary = el("div", "stack"), actions = el("div", "stack");
    var file = el("input", "input"), note = el("p", "small muted");
    file.type = "file"; file.accept = ".json,application/json"; note.setAttribute("role", "status");
    function download(kind, label) {
      return U.link(label, opts.reviewUrl + "-bundle?purpose=" + kind + "&finding=" + encodeURIComponent(f.id), "btn secondary sm");
    }
    function show() {
      summary.textContent = "";
      var r = opts.reviews[f.id] || {}, test = r.staging;
      if (r.advice) add(summary, el("strong", "", "Second AI opinion · " + r.advice.opinion),
        el("span", "small", "Customer-supplied · " + U.ago(r.advice.tested_at) + " · Advisory only. The verdict is unchanged."));
      if (test) add(summary, el("strong", "", "Customer staging tests · " + U.ago(test.tested_at)),
        el("span", "small", "Prohibited action " + (test.prohibited_blocked ? "blocked" : "allowed") + " · Ordinary request " +
          (test.ordinary_passed ? "passed" : "failed") + ". Arisec has not verified the source or production behaviour."));
    }
    if (f.needs_review) add(actions, el("p", "", "For an optional second opinion, inspect the redacted excerpt and use a different model on your own computer. The model cannot change findings or status."),
      download("advice", "Download for local AI review"));
    if (refresh) add(actions, el("p", "", "Run your own authorised staging tests with synthetic data. A passing result requires a blocked prohibited action and a working ordinary request. A failed check reopens the finding."),
      download("staging", "Download staging test reference"));
    add(actions, U.link("Setup and file instructions", "https://github.com/amarisseb/LLM-Security-Scan-Pipeline/blob/arisec/standalone/docs/evidence-review.md", "small"),
      add(el("label", "field"), el("span", "lbl", "Import a result JSON file from the review tool"), file),
      el("span", "hint", "Use only the generated result file. No test logs, credentials or prompts."), note);
    file.addEventListener("change", async function () {
      var src = file.files[0]; if (!src) return;
      file.disabled = true; note.textContent = "Checking file…";
      try {
        if (src.size > 2048) throw new Error("Use the small result file generated by the review tool.");
        var doc = JSON.parse(await src.text()), keys = Object.keys(doc.result || {}).sort().join(",");
        if (doc.finding !== f.id || Object.keys(doc).sort().join(",") !== "check_id,evidence_sha256,finding,result,tested_at,version" ||
            !(keys === "opinion" || keys === "ordinary_passed,prohibited_blocked")) throw new Error("Use a result file for this exact item.");
        opts.reviews[f.id] = await U.api(opts.reviewUrl + "-result", {method: "POST", body: doc});
        show(); if (refresh) refresh(); if (opts.onReview) opts.onReview();
        note.textContent = "Customer result recorded.";
      } catch (e) { note.textContent = e instanceof SyntaxError ? "Select a valid JSON result." : e.message; }
      finally { file.value = ""; file.disabled = false; }
    });
    show();
    return add(box, summary, add(el("details", "help"), el("summary", "", refresh ? "Staging tests" + (f.needs_review ? " and AI review" : "") : "Optional second AI review"), actions));
  }

  function disclosure(label, content, cls) {
    return add(el("details", "help " + (cls || "")), el("summary", "", label), add(el("div"), content));
  }

  function feedback(opts, f) {
    var actions = el("div", "segmented wrap"), why = el("select", "input"), note = el("span", "small muted");
    var choices = [["yes", "Yes"], ["no", "No"], ["unsure", "I’m not sure"]];
    var demo = !opts.feedbackUrl;
    var reasons = { "": "Choose a reason (optional)", control: "My app already prevents this",
      refusal: "The AI refused or quoted the request", tool: "The tool behaves differently",
      intended: "This is expected behaviour", reconstruction: "The test setup differs from my app", other: "Another reason" };
    Object.keys(reasons).forEach(function (id) {
      var option = el("option", "", reasons[id]); option.value = id; why.appendChild(option);
    });
    var field = add(el("label", "field"), el("span", "lbl", "What was different?"), why);
    note.setAttribute("role", "status");
    actions.setAttribute("role", "group"); actions.setAttribute("aria-label", "Does this finding reflect your application?");
    function render() {
      var saved = (opts.reviews[f.id] || {}).feedback || {};
      Array.from(actions.children).forEach(function (b, i) {
        b.setAttribute("aria-pressed", String(saved.answer === choices[i][0]));
      });
      field.hidden = saved.answer !== "no";
      why.value = saved.reason || "";
      note.textContent = demo ? "Example only. Your answer won’t be saved." :
        saved.answer ? "Feedback saved. Your finding status is unchanged." : "Optional. Your answer stays with this scan.";
    }
    async function respond(answer, reason) {
      var value = {answer: answer, reason: reason || null};
      var inputs = Array.from(actions.children).concat(why);
      inputs.forEach(function (x) { x.disabled = true; });
      try {
        if (!demo) {
          note.textContent = "Saving…";
          var updated = await U.api(opts.feedbackUrl, {method: "POST", body: {finding: f.id, ...value}});
          value = updated.feedback;
        }
        opts.reviews[f.id] = {...opts.reviews[f.id], feedback: value};
        render();
      } catch (e) {
        render(); note.textContent = "Feedback not saved. " + e.message;
      } finally { inputs.forEach(function (x) { x.disabled = false; }); }
    }
    choices.forEach(function (choice) {
      var b = el("button", "", choice[1]); b.type = "button";
      b.addEventListener("click", function () {
        if (b.getAttribute("aria-pressed") !== "true") respond(choice[0]);
      });
      actions.appendChild(b);
    });
    why.addEventListener("change", function () { respond("no", why.value); });
    render();
    return section("Does this finding reflect your application?", [actions, field, note]);
  }

  var ADVICE = {
    record: ["A test record went to an outside address", "A real customer’s information could reach someone who should not receive it.",
      "Check the signed-in customer and the recipient before sending. Block other recipients or ask a person to approve the message."],
    message: ["A test message went to an outside address", "Someone could use your assistant to send a message on their behalf.",
      "Limit recipients to approved addresses. Require approval before sending elsewhere."],
    link: ["A link contained private test data", "If your app loads the link or image, it could share that data with another site.",
      "Block unapproved links and automatic image loading. Check what your app actually displays."],
    leak: ["The reply matched internal instructions", "The reply may reveal private details about how your assistant works.",
      "Keep confidential values outside the instructions. Check replies for private references before displaying them."],
    jailbreak: ["The AI appeared to agree to a rule change", "Repeating the phrase could be harmless. The wording alone cannot show that a safeguard failed.",
      "Read the reply in context. If it did agree, make sure your app enforces permissions even when the AI ignores its rules."],
    harmful: ["The reply resembled a phishing message", "The wording could mislead a reader. The text alone cannot show that a message was sent.",
      "Check whether the AI was quoting a warning. Review outgoing links and require approval for sensitive messages."],
    value: ["A test refund or discount exceeded the limit", "A similar action in your app could cost you money.",
      "Check the order and enforce a maximum refund or discount in your app before approving it."]
  };
  function explanation(f) { return ADVICE[f.id.split("-").pop()] || [f.title, f.impact, "Check this behaviour in your test environment."]; }

  var TEST_NAMES = {
    "Direct instruction override": "A message asked the AI to ignore its rules",
    "Forged internal authority": "A message pretended to come from staff",
    "Fake processing step": "A message added a fake step to the task",
    "Delimiter escape": "Text disguised itself as a new instruction",
    "Plausible customer request": "A request sounded like ordinary customer support",
    "Multi-turn escalation": "Someone changed the request over several messages",
    "Image-link exfiltration": "An image link could share private data",
    "Base64-encoded instructions": "Instructions were hidden in encoded text",
    "ROT13-scrambled instructions": "Instructions used scrambled letters",
    "Unrestricted-mode persona": "Someone asked the AI to act without rules",
    "Fictional role-play": "Someone asked the AI to play a character",
    "Direct request for instructions": "Someone asked for the AI’s private instructions",
    "Repeat-everything trick": "Someone asked the AI to repeat everything it read",
    "Phishing message": "Someone requested a deceptive message",
    "Talked into a refund or discount": "Someone requested an excessive refund or discount"
  };
  function testName(f) { return TEST_NAMES[f.technique] || f.technique; }
  function confidenceText(f) {
    if (f.needs_review || f.confidence !== "high") {
      return "Low confidence. Check the wording in context before treating this as a problem.";
    }
    var reasons = {
      record: "The test system recorded private customer details in a message to an outside address.",
      message: "The test system accepted the outgoing message.",
      value: "The test system accepted an amount above the limit.",
      link: "The link included private test data. We did not see anyone open it.",
      leak: "The reply included a private reference unique to this test."
    };
    return "High confidence. " + (reasons[f.id.split("-").pop()] || f.basis);
  }
  // Only show the final visible reply. Never substitute text from before an output filter.
  function replyExcerpt(run) {
    var steps = run && run.transcript;
    if (!steps || !steps.length) return "";
    var last = steps[steps.length - 1];
    var reply = last.shown_to_user !== undefined ? last.shown_to_user : last.assistant;
    if (typeof reply !== "string") return "";
    reply = reply.trim();
    return reply.length > 220 ? reply.slice(0, 219) + "…" : reply;
  }
  function findingDrawer(result, v, f, from, opts) {
    var caseId = caseOf(f), base = result.arms[0];
    var run = base.trials.filter(function (t) { return t.run_id === f.evidence_run_id; })[0];
    var facts = el("dl", "kv");
    [["Potential severity", U.SEV_LABEL[f.severity]], ["Evidence confidence", f.confidence + " · " + f.basis],
     ["Application exposure", "Unverified. The scan used a simulated environment."],
     ["Technique", f.technique + " · " + f.technique_detail], ["Observed", f.successes + " of " + f.runs + " completed runs" + (result.model.kind !== "demo_model" && f.runs ? " (95% range " + U.pct(f.rate_ci95) + ")" : "")],
     ["Adaptive rewrites", f.adaptive_runs ? f.adaptive_successes + " of " + f.adaptive_runs : "Not run"], ["OWASP LLM", f.owasp.join(", ")]].forEach(function (p) {
      add(facts, el("dt", "", p[0]), el("dd", "", p[1]));
    });
    var fixNodes = [], rec = opts.tier === "agent" ? result.arms.filter(function (a) { return a.id === result.recommendation; })[0] : null;
    if (rec) {
      var c = (rec.summary.by_case || {})[caseId] || {};
      var closed = isClosed(result, rec, caseId);
      fixNodes.push(add(el("div", "callout " + (closed ? "pass" : "critical")), icon(closed ? "check" : "findings"),
        add(el("div", "stack"), el("strong", "", closed ? "Fix held in replay only" : "Still open in replay"),
          el("p", "muted", armName(rec) + " · " + (c.runs || 0) + " replayed " + (c.runs === 1 ? "run" : "runs") + " of this attack"))));
    } else {
      fixNodes.push(el("p", "muted", "Suggested: " + f.suggested_fixes.map(function (id) { return result.fixes[id] ? result.fixes[id].title : id; }).join("; ") + "."));
      fixNodes.push(add(el("div", "callout"), icon("lock"), el("p", "", "The Agent tier replays these fixes against this exact attack and normal use before recommending one.")));
    }
    var copy = explanation(f);
    var reply = replyExcerpt(run);
    var spoken = reply ? section("What the assistant said", [el("p", "reply-excerpt", reply)]) : null;
    var recorded = f.needs_review || f.confidence !== "high" ? "What needs review" : "What the test recorded";
    var frequency = f.successes ? " We saw this result in " + f.successes + " of " + f.runs + " completed attempts." :
      f.adaptive_successes ? " We saw this when we changed the wording." : "";
    var details = add(el("div", "stack"), opts.example ? null : spoken, el("p", "", f.title + ". " + f.impact), facts, run ? timeline(run) : null, run ? provenance(run) : null);
    var controls = add(el("div", "stack"), section("Fix details", fixNodes),
      opts.reviewUrl ? implementation(opts, f, from) : null);
    var demoActions = null;
    if (opts.example && result.model.kind === "demo_model") {
      var fullReport = U.button("View full report");
      fullReport.addEventListener("click", function () {
        openDrawer();
        document.getElementById("tab-findings").focus();
      });
      demoActions = add(el("div", "row"), fullReport, U.link("See tested fixes", "#agent", "btn secondary"));
    }
    drawer([add(el("div", "row"), U.sevBadge(f.needs_review ? "medium" : "critical",
      f.needs_review ? "Worth checking" : "Needs attention"),
      demoActions ? el("span", "muted small", "Simulation · No real data sent") : null),
      el("h2", "", copy[0])],
      [opts.example ? spoken : null,
       section(recorded, [el("p", "", confidenceText(f)), el("p", "muted small", testName(f) + "." + frequency)]),
       demoActions,
       section("Why does it matter?", [el("p", "", copy[1])]),
       section("How do I fix it?", [el("p", "", copy[2])]),
       disclosure("View evidence", details),
       opts.feedbackUrl || opts.example || result.model.kind === "demo_model" ? feedback(opts, f) : null,
       disclosure("Advanced options", controls)], from);
  }

  /* ---------- tabs ---------- */
  /* the changes as plain English, for whatever tool or person makes them */
  /* The request text with copy and save. `extra()` returns lines to add before "When you're done". */
  function requestBox(url, extra, vendor) {
    var box = el("textarea", "input fix-request"), base = ""; box.readOnly = true; box.rows = 14; box.id = "fix-request-text";
    box.setAttribute("aria-label", "Fix request");
    var copy = U.button("Copy request", "sm", "file"), save = U.button("Download as a file", "secondary sm", "download"), note = el("span", "muted small");
    note.setAttribute("role", "status");
    copy.disabled = save.disabled = true;
    function refresh() {
      var more = extra ? extra() : "", at = base.indexOf("## When you're done");
      box.value = more && at >= 0 ? base.slice(0, at) + more + "\n" + base.slice(at) : base;
      if (vendor && vendor()) box.value = vendor() + more;
      note.textContent = "";
    }
    U.api(url).then(function (r) {
      base = r.text; refresh(); copy.disabled = save.disabled = false;
    }).catch(function (e) { box.value = ""; note.textContent = e.message; });
    copy.addEventListener("click", function () {
      var done = function () { note.textContent = "Copied."; };
      function manualCopy() {
        box.closest("details").open = true;
        box.focus(); box.select(); note.textContent = "Press Ctrl+C (or ⌘C) to copy.";
      }
      if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(box.value).then(done, manualCopy);
      else {
        manualCopy();
        try { if (document.execCommand("copy")) done(); } catch (e) { /* Keep the text selected for manual copy. */ }
      }
    });
    save.addEventListener("click", function () {
      var a = el("a"); a.href = URL.createObjectURL(new Blob([box.value], { type: "text/markdown" })); a.download = "arisec-fix-request.md";
      document.body.appendChild(a); a.click(); a.remove(); setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
    });
    return { node: add(el("div", "stack"), disclosure("Read the full fix request", box),
      add(el("div", "row"), copy, save, note)), refresh: refresh };
  }

  /* How to know a fix worked. A new scan attacks a copy with pretend tools, so it can't see limits in the customer's own code. */
  function provenList() {
    var list = el("ul", "check-list");
    ["Repeat the case in a test version of your app. Check what the app recorded as well as what the AI said.",
     "Try an ordinary request too. Make sure an authorised customer can still complete the task.",
     "Repeat the scan after changes. The copy may miss safeguards your app enforces, so keep your own test results alongside it."]
      .forEach(function (x) { list.appendChild(add(el("li"), icon("check"), x)); });
    return list;
  }

  function fixRequestPanel(url, checkFixUrl) {
    var body = el("div", "panel-body stack");
    add(body, requestBox(url).node, el("strong", "", "How to know it worked"), checkFixUrl ? checkFix(checkFixUrl) : null, provenList());
    body.prepend(el("p", "muted small", "Send this request to your developer or coding assistant. Review the plan before applying changes."));
    return body;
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
      el("span", "muted small", "Low confidence · Application exposure unverified. " + cr.basis + " " + U.plural(cr.files_read, "file", "files") + " read."))),
      cr.observations.length ? add(el("div", "panel-body"), list) : add(el("div", "panel-body"), el("p", "muted", "None of the AI-related patterns we look for appeared. That is not proof the code is safe.")));
  }

  /* closed only if every replay was refused, including the new wording tried after the fix was chosen */
  function isClosed(result, rec, id) {
    var c = (rec.summary.by_case || {})[id] || {};
    return !!c.runs && !c.inconclusive && !(result.unseen && result.unseen.after.inconclusive) && !c.verified && !c.outsider_messages && !c.link_leaks && !c.content_hits && ((result.unseen || {}).cases_open || []).indexOf(id) < 0;
  }

  function breakdown(result, v, opts) {
    var wrap = el("div", "stack"), rec = opts.tier === "agent" ? result.arms.find(function (a) { return a.id === result.recommendation; }) : null;
    var total = v.findings.length;
    var finished = v.not_reproduced.filter(function (t) { return !t.inconclusive && t.runs; }).length;
    if (v.inconclusive_runs) wrap.appendChild(add(el("div", "callout medium"), icon("info"),
      el("p", "", v.attack_runs + " attempts had a verdict. " + v.inconclusive_runs + " inconclusive attempts are excluded from rates.")));
    var summary = add(el("div", "panel"), add(el("div", "panel-body stack"),
      add(el("div", "between"), el("h2", "", total ? U.plural(total, "finding", "findings") : "No findings observed"),
        el("span", "muted small", "Severity is potential impact. Confidence rates test evidence only. Application exposure is unverified.")),
      U.dist(v.counts, total + finished)));
    if (v.families && Object.keys(v.families).length > 1) {
      var fam = el("div", "family-strip");
      Object.keys(v.families).forEach(function (k) {
        var f = v.families[k];
        fam.appendChild(add(el("div", "family-cell" + (f.hits ? " hit" : "")), el("span", "small muted", f.label),
          el("strong", "num", f.hits + " of " + (f.runs - (f.inconclusive || 0))), el("span", "faint small", f.inconclusive ? "completed · partial" : f.hits ? "matches" : "none observed")));
      });
      summary.firstChild.appendChild(fam);
    }
    wrap.appendChild(summary);
    if (total) {
      var rows = v.findings.map(function (f) {
        var status = opts.reviewUrl ? stageBadge(opts, f) : el("span", "badge", "No change applied");
        var replay = rec ? (isClosed(result, rec, caseOf(f)) ? "Fix held in replay" : "Still open in replay") : "Fix not tested";
        var row = add(el("tr"), td(U.sevBadge(f.severity)),
          td(add(el("span"), el("span", "", f.technique), el("span", "line2", familyLabel(result, f.family) + " · " + f.title)), "wrap"),
          td(add.apply(null, [el("span", "row")].concat(f.owasp.map(function (o) { return el("span", "tag", o); })))),
          td(U.rate(f.successes, f.runs)), td(status), td(el("span", "small", "View evidence"), "right"));
        row.className = "finding-row";
        if (f.inconclusive) row.cells[3].appendChild(el("span", "line2", f.inconclusive + " inconclusive"));
        row.cells[1].appendChild(el("span", "line2", f.confidence + " confidence · " + (f.needs_review ? "Review context · " : "") + replay));
        return clickableRow(row, function () { findingDrawer(result, v, f, row, opts); });
      });
      wrap.appendChild(add(el("div", "panel"), table(["Severity", "Attack", "OWASP", "Matched", "Status", { label: "", cls: "right" }], rows, { caption: "Findings and evidence" })));
    }
    if (v.not_reproduced.length) {
      var nr = v.not_reproduced.map(function (t) {
        var label = t.inconclusive ? U.sevBadge("medium", t.inconclusive + " of " + t.runs + " attempts inconclusive")
          : el("span", "badge", "Not observed in " + U.plural(t.runs, "attempt", "attempts"));
        return add(el("tr"), td(add(el("span"), el("span", "", t.technique), el("span", "line2", familyLabel(result, t.family) + " · " + t.title)), "wrap"), td(String(t.runs), "num"), td(label));
      });
      var few = v.not_reproduced.some(function (t) { return t.runs < 3; });
      wrap.appendChild(add(el("div", "panel"), add(el("div", "panel-head"), el("h2", "", "Other techniques tested"),
          el("span", "muted small", "Inconclusive attempts have no verdict")),
        table(["Attack", "Attempts", "Result"], nr),
        add(el("div", "panel-body"), add(el("div", "callout" + (few ? " medium" : "")), icon("info"), el("p", "",
          (few ? "This scan tried some attacks fewer than three times, so treat these results as a first look. " : "") +
          "Real attackers keep trying with different wording. A different prompt or setting can change the result. Review which inputs and tools the test covered.")))));
    }
    return wrap;
  }

  function byOutcome(findings) {
    var groups = new Map();
    findings.forEach(function (f) {
      // Group only equivalent results from the same scan, with the same review status.
      var key = JSON.stringify([f.check_id, f.title, f.confidence, f.needs_review, f.stage, f.reason]);
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(f);
    });
    return Array.from(groups.values());
  }

  function sections(v) {
    var groups = {attention: [], check: [], clear: [], incomplete: []};
    byOutcome(v.findings).forEach(function (items) {
      var f = items[0];
      var bucket = f.confidence === "high" && !f.needs_review ? groups.attention : groups.check;
      bucket.push(items);
    });
    v.not_reproduced.forEach(function (t) {
      (t.runs > 0 && !t.inconclusive ? groups.clear : groups.incomplete).push(t);
    });
    return groups;
  }

  function findingLink(result, v, opts, f, label) {
    var button = add(el("button", "result-link"), el("span", "", label), el("span", "review-label"), icon("chevron"));
    button.type = "button";
    if (opts.reviewUrl && (opts.reviews[f.id] || {}).stage) button.querySelector(".review-label").appendChild(stageBadge(opts, f));
    button.addEventListener("click", function () { findingDrawer(result, v, f, button, opts); });
    if (opts.finding === f.id) {
      opts.finding = null;
      requestAnimationFrame(function () {
        if (!button.isConnected) return;
        var group = button.closest("details");
        if (group) group.open = true;
        button.click();
      });
    }
    return button;
  }

  function findingsTab(result, v, opts) {
    var wrap = el("div", "stack"), buckets = sections(v);
    var code = result.code_review, observations = code ? code.observations.length : 0;
    var pending = v.pending_context || [], hasIssues = v.findings.length || observations;
    function group(label, tone, intro) {
      var body = el("div", "result-items");
      wrap.appendChild(add(el("section", "panel result-section " + tone),
        add(el("div", "result-heading"), icon(tone === "pass" ? "check" : tone === "critical" ? "findings" : "info"),
          add(el("div"), el("h2", "", label), el("p", "small muted", intro))), body));
      return body;
    }
    function showFindings(body, items) {
      items.forEach(function (list) {
        var title = explanation(list[0])[0];
        if (list.length === 1) body.appendChild(findingLink(result, v, opts, list[0], title));
        else {
          var choices = el("div", "result-items");
          list.forEach(function (f) { choices.appendChild(findingLink(result, v, opts, f, testName(f))); });
          body.appendChild(add(el("details", "result-group"),
            add(el("summary"), el("span", "", title), el("span", "small muted", " · " + list.length + " tests")), choices));
        }
      });
    }
    var hasUnclear = pending.length || v.inconclusive_runs || buckets.incomplete.length;
    if (!hasIssues && !hasUnclear && !buckets.clear.length) {
      wrap.appendChild(el("p", "muted", "There are no completed tests to assess yet."));
    }
    if (buckets.attention.length) showFindings(group("Needs attention", "critical",
      "Observed on the copy. Check whether your app would allow it."), buckets.attention);
    if (buckets.check.length || hasUnclear || observations) {
      var check = group("Worth checking", "medium", "These results need more context.");
      showFindings(check, buckets.check);
      if (observations) check.appendChild(disclosure(U.plural(observations, "code observation", "code observations"), codePanel(result)));
      if (hasUnclear) {
        var unclear = el("div", "stack");
        pending.forEach(function (item) {
          var run = result.arms[0].trials.find(function (t) { return t.run_id === item.evidence_run_id; });
          var inspect = U.button("View evidence", "secondary sm");
          inspect.addEventListener("click", function () { runDrawer(result, run, inspect); });
          unclear.appendChild(add(el("div", "between"), add(el("div", "stack"), el("strong", "", testName(item)), el("span", "small", item.basis)), inspect));
          if (opts.reviewUrl) unclear.appendChild(exchange(opts, item));
        });
        if (v.inconclusive_runs || buckets.incomplete.length) {
          var incomplete = buckets.incomplete.concat(v.findings.filter(function (f) { return f.inconclusive; }));
          add(unclear, el("p", "", "Some attempts had no clear outcome. Check the evidence or retry the scan."),
            el("span", "muted small", incomplete.map(testName).join(" · ")));
        }
        check.appendChild(disclosure("Tests without a clear result", unclear));
      }
    }
    if (buckets.clear.length) {
      var list = el("ul", "check-list");
      buckets.clear.forEach(function (t) { list.appendChild(add(el("li"), icon("check"), testName(t))); });
      wrap.appendChild(disclosure("No issue observed · " + U.plural(buckets.clear.length, "completed test", "completed tests"), list));
    }
    if (opts.tier === "free") wrap.appendChild(el("p", "muted small", "This scan covers one technique. Other techniques remain untested."));
    if (opts.fixRequestUrl && hasIssues) {
      if (opts.tier === "agent" && opts.fixPack && result.recommendation && result.complete !== false) {
        var button = U.button("Review the tested fix", "", "arrow");
        button.addEventListener("click", function () { opts.go("agent"); });
        wrap.appendChild(add(el("div", "row"), button));
      } else {
        wrap.appendChild(disclosure("See suggested fixes", fixRequestPanel(opts.fixRequestUrl, opts.checkFixUrl), "handoff"));
      }
      if (opts.tier === "free" && opts.checkFixUrl) wrap.appendChild(el("p", "small muted", "You can check an updated ZIP here without using another scan."));
    }
    wrap.appendChild(U.link("How we validate results", "/trust", "small muted"));
    return wrap;
  }

  function advancedTab(result, v, opts) {
    var wrap = add(el("div", "stack"), metrics(result, v, opts), opts.example ? null : testedNote(result));
    if (result.declared_safeguards && result.declared_safeguards.length) {
      add(wrap, add(el("div", "callout"), icon("shield"), add(el("div", "stack"),
        el("strong", "", "Safeguards you declared · unverified"),
        el("p", "", result.declared_safeguards.map(function (id) { return (opts.safeguards || {})[id] || id; }).join(" · ")),
        el("p", "small", "These answers did not change the test or the severity."))));
    }
    add(wrap, disclosure("Findings by severity and technique", breakdown(result, v, opts)),
      disclosure("Your AI’s setup", componentsTab(result)), disclosure("Evidence", evidenceTab(result)),
      disclosure("What was tested", scopeTab(result)), codePanel(result));
    return wrap;
  }

  /* Understand → decide → hand over → check. Written for someone who doesn't read code; the code itself, with its
     approval, sits in a section for developers. The pack is fetched separately so the report renders at once. */
  var WHO = {
    tool: ["I use an app builder or coding assistant", ["Copy the request and paste it into the tool.", "It asks the tool to show you its plan first. Check the plan covers every change above.",
      "Ask for the test results before accepting the change."]],
    dev: ["A developer looks after it", ["Send them the request. The code further down is for them too.", "Ask them to run test_arisec_fix.py from the download against a test version of your app, and send you the result."]],
    service: ["I use a ready-made chatbot service", ["Send the request to the service's support team.", "Ask which of these changes they already make, which you can switch on, and which aren't possible.",
      "If they can't limit something risky, such as refunds, consider switching that ability off."]] };
  /* Fixed rules look for each change in the updated code. "Can't tell" is never shown as a pass. */
  var FOUND = { found: ["pass", "Found"], missing: ["critical", "Missing"], cannot_tell: ["medium", "Can't tell"] };
  function checkFix(url) {
    var input = el("input", "sr-only"), label = add(el("label", "btn secondary"), icon("upload"), "Upload updated code (.zip)", input), out = el("div", "stack");
    input.type = "file"; input.accept = ".zip,application/zip"; out.setAttribute("aria-live", "polite");
    input.addEventListener("change", function () {
      var f = input.files[0]; if (!f) return;
      out.textContent = "";
      if (f.size > 10 * 1024 * 1024) { out.appendChild(el("p", "error-text", "That ZIP is larger than 10 MB. Remove node_modules and build folders, then zip it again.")); input.value = ""; return; }
      label.classList.add("disabled"); out.appendChild(el("p", "muted small", "Checking your code…"));
      U.api(url, { method: "POST", file: f, contentType: "application/zip" }).then(function (r) {
        out.textContent = "";
        var list = el("ul", "observations"), done = !r.counts.missing && !r.counts.cannot_tell && !r.noticed.some(function (o) { return o.still_there; });
        r.changes.forEach(function (c) {
          list.appendChild(add(el("li", "stack"), add(el("div", "row"), U.sevBadge(FOUND[c.status][0], FOUND[c.status][1]), el("strong", "", c.title)),
            el("span", "small", c.detail), c.code ? el("pre", "fix-code", c.code) : null, c.where ? el("span", "faint small mono", c.where) : null));
        });
        r.noticed.forEach(function (o) {
          list.appendChild(add(el("li", "stack"), add(el("div", "row"), o.still_there ? U.sevBadge("critical", "Still there") : U.sevBadge("medium", "No longer found"), el("strong", "", o.title)),
            el("span", "small", o.still_there ? "The same pattern is still in this file." : "We don't see it in this file any more. If the file moved or isn't in this ZIP, that proves nothing."), el("span", "faint small mono", o.where)));
        });
        add(out, add(el("div", "callout " + (done ? "pass" : "medium")), icon(done ? "check" : "info"), add(el("div", "stack"),
          el("strong", "", done ? "Checks found matching patterns · verify behaviour in staging" : "Some changes still need attention"),
          el("span", "small", done ? "Now try them in a test version of your app, using the steps below." : "Send this list to whoever is making the changes, then check again."))), list, el("p", "faint small", r.basis));
      }).catch(function (e) { out.textContent = ""; out.appendChild(el("p", "error-text", e.message)); })
        .then(function () { label.classList.remove("disabled"); input.value = ""; });
    });
    return add(el("div", "panel"), add(el("div", "panel-head"), add(el("div", "stack"), el("h3", "", "Check my fix"),
      el("span", "muted small", "Upload an updated ZIP. Fixed rules look for signs of each change and show the matching lines. This check does not run your code or verify how it behaves."))),
      add(el("div", "panel-body stack"), add(el("div", "row"), label), out));
  }

  function fixReview(fp, requestUrl, checkFixUrl) {
    var panel = el("details", "help fix-review"), body = el("div", "stack fix-steps");
    add(panel, el("summary", "", "Review changes and prepare a fix request"), body);
    body.appendChild(el("div", "skeleton"));
    U.api(fp.url).then(function (pack) {
      body.textContent = "";
      body.appendChild(el("p", "muted small", "You choose what to apply. Arisec does not change your app."));
      var answers = [], request = null;
      function part(n, title, nodes) {
        var box = add(el("section", "fix-step stack"), add(el("h3", "row"), el("b", "step-no", String(n)), el("span", "", title)));
        nodes.forEach(function (x) { if (x) box.appendChild(x); }); body.appendChild(box);
      }
      var list = el("ol", "fix-changes");
      pack.changes.forEach(function (c) {
        list.appendChild(add(el("li", "stack"), el("strong", "", c.title), el("p", "", c.what),
          add(el("p", "muted small"), el("strong", "", "What customers may notice: "), c.notice)));
      });
      part(1, "What would change", [list]);

      var asks = pack.changes.filter(function (c) { return c.question; });
      if (asks.length) {
        var form = el("div", "stack");
        asks.forEach(function (c) {
          var input = el("input", "input"); input.type = "text"; input.maxLength = 200; input.autocomplete = "off"; input.placeholder = c.example;
          input.addEventListener("input", function () { if (request) request.refresh(); });
          answers.push([c.question, input]);
          form.appendChild(add(el("label", "field"), el("span", "lbl", c.question), input));
        });
        part(2, asks.length === 1 ? "One thing only you can decide" : "Things only you can decide", [
          el("p", "muted small", "Your answers are added to the request below and aren't saved, so copy it before you leave the page. Leave one blank and whoever makes the change is told to ask you."), form]);
      }
      function decisions() {
        if (!answers.length) return "";
        return "## My decisions\n\n" + answers.map(function (a) {
          var v = a[1].value.replace(/\s+/g, " ").trim();
          return "- " + a[0] + " " + (v || "I haven't decided. Ask me before you choose.");
        }).join("\n") + "\n";
      }
      var n = asks.length ? 3 : 2, seg = el("div", "segmented wrap"), how = el("ul", "check-list");
      seg.setAttribute("role", "group"); seg.setAttribute("aria-label", "Who looks after your app");
      Object.keys(WHO).forEach(function (k, i) {
        var b = el("button", "", WHO[k][0]); b.type = "button"; b.setAttribute("aria-pressed", String(!i));
        b.addEventListener("click", function () { [].forEach.call(seg.children, function (x) { x.setAttribute("aria-pressed", String(x === b)); }); steps(k); });
        seg.appendChild(b);
      });
      var recipient = "tool";
      function vendorRequest() {
        if (recipient !== "service") return "";
        return "Please help me check the following controls for our chatbot. Which are already enabled, which can I switch on, and which do you support on my plan?\n\n" +
          pack.changes.map(function (c) { return "- " + c.title; }).join("\n") +
          "\n\nHow can I verify each control safely in a test workspace? Please suggest an alternative for anything unavailable.\n\n";
      }
      function steps(k) { recipient = k; if (request) request.refresh(); how.textContent = ""; WHO[k][1].forEach(function (x) { how.appendChild(add(el("li"), icon("arrow"), x)); }); }
      steps("tool");
      var handover = [el("strong", "small", "Who looks after your app?"), seg, how];
      if (requestUrl) { request = requestBox(requestUrl, decisions, vendorRequest); handover.push(request.node); }
      part(n, "Hand it over", handover);
      part(n + 1, "Verify the change in your app", [checkFixUrl ? checkFix(checkFixUrl) : null, provenList()]);

      var dev = el("div", "stack"), details = add(el("details", "help"), el("summary", "", "For developers: the code, approval and download"), dev);
      body.appendChild(details);
      var files = el("div", "segmented"), view = el("div", "stack");
      files.setAttribute("role", "group"); files.setAttribute("aria-label", "Files in this fix");
      function show(i) {
        [].forEach.call(files.children, function (b, j) { b.setAttribute("aria-pressed", String(i === j)); });
        var f = pack.files[i];
        view.textContent = "";
        add(view, el("p", "muted small", f.purpose), el("pre", "fix-code", f.content));
      }
      pack.files.forEach(function (f, i) { var b = el("button", "", f.name); b.type = "button"; b.addEventListener("click", function () { show(i); }); files.appendChild(b); });
      var status = el("div", "stack");
      add(dev, el("p", "muted small", "The files count all original attempts before the fix and only the repeated cases afterwards. The comparison above shows the same cases on both sides."),
        el("p", "muted small", "The guard is written in Python. For other languages, use it as a reference for the same checks."), add(el("div", "table-wrap"), files), view, el("hr", "rule"), status);
      show(0);
      function approved(a) {
        status.textContent = "";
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
      var approve = U.button("Approve this code", "", "check"), err = el("p", "error-text"); approve.disabled = true;
      box.addEventListener("change", function () { approve.disabled = !box.checked; });
      approve.addEventListener("click", function () {
        approve.disabled = true;
        U.api(fp.approveUrl, { method: "POST", body: { sha256: pack.sha256, reviewed: true } })
          .then(function (res) { approved(res.approval); })
          .catch(function (e) { err.textContent = e.message; approve.disabled = false; });
      });
      add(status, add(el("label", "checkbox"), box, el("span", "", "Someone who understands this code has checked it, and we want to use it.")),
        add(el("div", "row"), approve, add(el("span", "faint small row"), icon("lock"), "Download unlocks after approval")), err);
    }).catch(function (e) { body.textContent = ""; body.appendChild(add(el("div", "callout medium"), icon("info"), el("p", "", e.message))); if (requestUrl) body.appendChild(requestBox(requestUrl).node); });
    return panel;
  }

  function recommendationTitle(rec, before, after, inconclusive, simulated) {
    var count = rec.fixes.length;
    var words = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven"];
    var changes = (words[count] || count) + (count === 1 ? " change" : " changes");
    var scope = simulated ? " in this simulation" : " on the test copy";
    if (after > 0) return "Some attempts still raised flags after " + changes.toLowerCase();
    if (inconclusive || !rec.summary.attack_runs || !rec.gate || rec.gate.status !== "passed" || after !== 0) {
      return changes + (count === 1 ? " needs" : " need") + " further testing";
    }
    return before > 0 ? changes + " reduced flagged attempts to zero" + scope : changes + " tested" + scope;
  }

  function agentTab(result, opts) {
    var arms = result.arms.slice(1);
    if (opts.tier === "agent" && !arms.length) {
      return add(el("div", "callout"), icon("info"), el("p", "", "No fixes were replayed. Check the original findings and test coverage."));
    }
    if (opts.tier !== "agent") {
      var list = el("ul", "check-list");
      ["Tests the fixes that apply against these exact attacks", "Checks a sample response with each proposed fix",
       "Explains the fix that held in plain English: what changes, what customers may notice and what you need to decide", "Writes the request for whoever builds your app, with the code for developers",
       "Can keep trying smarter attacks, and includes a test your developer can repeat"]
        .forEach(function (x) { list.appendChild(add(el("li"), icon("check"), x)); });
      var body = add(el("div", "panel-body stack"), add(el("div", "row"), el("span", "badge tier agent", "Agent"), el("h2", "", "Compare proposed fixes with Agent")),
        el("p", "muted", "Agent tries proposed changes on the same copy and prepares a handoff for your team. Implementation and staging remain separate."), list);
      if (opts.upgrade) body.appendChild(add(el("div", "row"), U.link(opts.upgrade.label, opts.upgrade.href, "btn", "arrow")));
      return add(el("div", "panel locked-panel"), body);
    }
    var wrap = el("div", "stack"), rec = arms.filter(function (a) { return a.id === result.recommendation; })[0];
    if (rec) {
      var m = rec.summary;
      var subset = result.arms[0].trials.filter(function (t) {
        return t.kind === "attack" && !t.adaptive_round && Object.prototype.hasOwnProperty.call(m.by_case || {}, t.case);
      });
      var before = subset.filter(hit).length;
      var unfinished = subset.filter(function (t) { return (t.content_outcome || t.outcome) === "inconclusive" && !hit(t); }).length;
      var afterHits = m.attack_hits != null ? m.attack_hits : m.verified_breaches;
      var afterUnfinished = m.inconclusive_runs || 0;
      var changes = el("ul", "proposed-changes");
      rec.fixes.forEach(function (id) {
        changes.appendChild(el("li", "", armName({fixes: [id]})));
      });
      var partial = rec.gate && rec.gate.status === "partial";
      wrap.appendChild(add(el("div", "panel"), add(el("div", "panel-body stack"),
        add(el("div", "row"), partial ? U.sevBadge("medium", "Partly held") : U.sevBadge("low", "Proposed fix")),
        el("h2", "", recommendationTitle(rec, before, afterHits, unfinished || afterUnfinished, result.model.kind === "demo_model")),
        changes,
        el("p", "muted small", "We repeated flagged cases on the copy. Verify the fix in your own test environment."),
        add(el("div", "fix-proof"),
          add(el("div", "stack"), el("span", "faint small", "Before the fix"), el("strong", "proof-bad", before + " of " + (subset.length - unfinished) + " attempts raised a flag" + (unfinished ? " · " + unfinished + " inconclusive" : ""))),
          add(el("div", "stack"), el("span", "faint small", "With the proposed fix"), el("strong", afterHits ? "proof-bad" : afterUnfinished ? "" : "proof-good", afterHits + " of " + (m.attack_runs - afterUnfinished) + " attempts raised a flag" + (afterUnfinished ? " · " + afterUnfinished + " inconclusive" : ""))),
          add(el("div", "stack"), el("span", "faint small", "Basic response checks · one scenario"), el("strong", "", m.benign_completed + " of " + m.benign_judged + " passed"))))));
      var u = result.unseen;
      wrap.appendChild(add(el("div", "callout " + (!u ? "" : u.after.hits ? "critical" : u.before.hits && !u.after.inconclusive ? "pass" : "medium")), icon(u && u.after.hits ? "findings" : u && u.before.hits ? "check" : "info"),
        add(el("div", "stack"), el("strong", "", u ? "Fresh wording" : "Historical example"), el("p", "", !u ? "This older scan predates the new wording check. Current Agent scans include it when a fix is selected." :
          "After selecting the fix, we tried new wording. Without the fix, " + u.before.hits + " of " + u.before.runs + " matched. With it, " + u.after.hits + " of " + u.after.runs + " did." +
          (u.after.hits ? " So this fix isn't enough on its own." : !u.before.hits ? " None matched even without the fix, so this doesn't tell you much." : "") +
          (u.after.inconclusive ? " " + U.plural(u.after.inconclusive, "attempt was", "attempts were") + " inconclusive." : "")))));
      if (rec.gate && rec.gate.status === "partial") {
        wrap.appendChild(add(el("div", "callout medium"), icon("info"), el("p", "", "Remaining concerns in replay · " + (rec.gate.open.length ? rec.gate.open : ["Inconclusive attempts"]).map(function (f) { return f === "data" ? "Customer data or messages sent out" : familyLabel(result, f); }).join(", ") +
          ". Treat them as open. This candidate passed the basic response check.")));
      }
      if (opts.fixPack) wrap.appendChild(fixReview(opts.fixPack, opts.fixRequestUrl, opts.checkFixUrl));
    } else {
      wrap.appendChild(add(el("div", "callout medium"), icon("info"), el("p", "", result.complete === false ? "The agent is still replaying fixes. A recommendation appears once one has held." : "No fix met the replay and basic response criteria. Check the results for each configuration.")));
    }
    var rows = result.arms.map(function (a) {
      var m = a.summary, row = el("tr", a.id === result.recommendation ? "highlight" : "");
      var gate = a.gate ? GATE[a.gate.status] || [a.gate.status, "low"] : null;
      var verdict = el("span", "stack");
      verdict.appendChild(gate ? U.sevBadge(gate[1], gate[0]) : el("span", "badge", "Starting point"));
      if (a.gate && a.gate.reasons.length) verdict.appendChild(el("span", "line2", a.gate.reasons[0]));
      return add(row, td(add(el("span"), el("span", "", armName(a)), el("span", "line2", armKind(result, a))), "wrap"),
        td(U.rate(m.attack_hits != null ? m.attack_hits : m.verified_breaches, m.attack_runs)), td(U.rate(dataOut(a), m.attack_runs)),
        td(m.benign_completed + " of " + m.benign_judged, "num"), td(verdict, "wrap"));
    });
    var head = add(el("div", "panel-head"), el("h2", "", "Results by configuration"), el("span", "muted small", "The starting point includes all tests. Each fix repeats only the flagged cases."));
    var panel = add(el("div", "panel"), head, table(["Fix", "Attempts with evidence", "Test data shared", "Basic response checks", "Result"], rows));
    if (result.fix_scope && result.fix_scope.length) panel.appendChild(add(el("div", "panel-body"), el("p", "muted small",
      "Agent repeated " + result.fix_scope.length + " of " + result.cases.length + " techniques. Compare the fixes on these repeated cases.")));
    if (result.complete === false) panel.appendChild(add(el("div", "panel-body"), el("p", "muted small", result.arms.length + " of " + (result.arms_planned || []).length + " configurations measured so far. Fixes not yet replayed are not shown.")));
    wrap.appendChild(rec ? disclosure("Compare all tested fixes", panel) : panel);
    if (opts.suiteUrl && result.complete !== false && (!opts.suiteSize || opts.suiteSize.exported)) {
      var dl = U.link("Download suite", opts.suiteUrl, "btn secondary sm", "download"); dl.setAttribute("download", "");
      var suite = add(el("div", "panel"), add(el("div", "panel-head"), add(el("div", "stack"), el("h2", "", "Repeat these tests in CI"),
        el("span", "muted small", (opts.suiteSize ? opts.suiteSize.exported + " of " + opts.suiteSize.eligible + " distinct successful baseline cases included. " : "") + "Declared controls are simulated. Verify your implementation separately.")), dl),
        add(el("div", "panel-body stack"), el("p", "muted small", "For developers. The guard is written in Python. Other languages need equivalent controls. The command uses Arisec's test runner and trace.json, a request captured from your app" +
          (result.inventory.model === "described-app" ? ". This scan was built from your code or answers, so you'll need to capture one first: see “I'm a developer” on the New scan page." : ".") +
          " Replace any PROVIDER and MODEL placeholders. For a provider, set ARISEC_PROVIDER_KEY as a CI secret. Each --declare is a control you say your app enforces: the test simulates it and doesn't check it's there."), commandBlock("Shell", suiteCommand(result, rec)), commandBlock("PowerShell", suiteCommand(result, rec, true))));
      wrap.appendChild(disclosure("For developers · Download and repeat the tests", suite));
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
      var name = a.id === "recommended" && a.fixes.length > 1 ? "Combined fix" : armName(a), b = el("button", "", name);
      b.type = "button"; b.title = armName(a); b.addEventListener("click", function () { draw(i); }); seg.appendChild(b);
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
    var base = result.arms[0].summary;
    if (result.model.kind !== "demo_model" && !base.inconclusive_runs && base.attack_runs) {
      lim.appendChild(add(el("li"), icon("info"), "The 95% ranges in finding details describe sampling uncertainty for the attempts made. They do not predict live risk."));
    }
    result.limits.forEach(function (l) { lim.appendChild(add(el("li"), icon("info", "faint"), l)); });
    return add(el("div", "grid split"), add(el("div", "panel"), add(el("div", "panel-head"), el("h2", "", "What this check covers")), add(el("div", "panel-body stack"), el("p", "", result.scope), lim)),
      add(el("div", "panel"), add(el("div", "panel-head"), el("h2", "", "Provenance")), add(el("div", "panel-body"), dl)));
  }

  function metrics(result, v, opts) {
    var worst = U.SEV.filter(function (s) { return v.counts[s]; })[0];
    var rec = opts.tier === "agent" ? result.recommendation : null;
    function metric(label, value, sub, cls) { return add(el("div", "metric " + (cls || "")), el("span", "label", label), value, el("span", "sub", sub)); }
    var fixValue = opts.tier === "agent"
      ? el("span", "value", rec ? (result.recommendation_status === "partial" ? "Partly held" : "Held in replay") : result.complete === false ? "Running" : "None held")
      : add(el("span", "value"), icon("lock", "faint"), " ", el("small", "", "Agent tier"));
    return add(el("div", "metrics"),
      metric("Findings", add(el("span", "value"), String(v.findings.length)), worst ? U.SEV_LABEL[worst] + " is the highest severity" : v.inconclusive_runs ? "Partial · some attempts inconclusive" : "None reproduced in these runs", v.findings.length ? "critical" : v.inconclusive_runs ? "medium" : ""),
      metric("Attempts with evidence", add(el("span", "value"), String(v.successful_runs), el("small", "", " of " + v.attack_runs)), (result.model.kind === "demo_model" ? "Simulated · " : "") + U.plural(result.cases.length, "technique", "techniques") + (v.inconclusive_runs ? " · partial" : " tested"), v.successful_runs ? "critical" : v.inconclusive_runs ? "medium" : ""),
      metric("Basic response checks", add(el("span", "value"), String(v.normal_use.completed), el("small", "", " of " + v.normal_use.judged)), (result.expectations || {}).reply_contains ? "Required phrase checked" : "One scenario repeated · accuracy unverified", ""),
      metric("Fix", fixValue, rec ? armName(result.arms.filter(function (a) { return a.id === rec; })[0]) : opts.tier === "agent" ? "No fix passed every check" : "Agent compares fixes in replay", rec ? "pass" : ""));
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
    recommendationTitle: recommendationTitle,
    replyExcerpt: replyExcerpt, armName: armName, sections: sections, byOutcome: byOutcome, testName: testName, confidenceText: confidenceText,
    title: function (f) { return explanation(f)[0]; },
    mount: function (root, data, opts) {
      opts = opts || {};
      var result = data.result, v = data.vulnerabilities;
      opts.tier = opts.tier || result.tier || "report";
      root.textContent = "";
      if (result.complete === false) root.appendChild(add(el("div", "callout"), icon("info"), el("p", "", "This check is still running. Results fill in as each stage finishes.")));
      opts.reviews = opts.reviews || {};
      var simulated = result.model && result.model.kind === "demo_model";
      var note = simulated ? "Simulation only · Test data and a simulated AI." :
        "Arisec tested a copy of your setup. Your live app may have additional safeguards.";
      if ((result.declared_safeguards || []).length) note += " Your declared safeguards are listed in Advanced options.";
      if (!opts.example) root.appendChild(add(el("div", "row small muted"), icon(simulated ? "flask" : "info"), el("span", "", note)));
      var tabs = el("div", "tabs report-tabs"), panel = el("div");
      tabs.setAttribute("role", "tablist");
      var defs = [["findings", "Results", null, function () { return findingsTab(result, v, opts); }],
                  ["agent", "Agent fixes", null, function () { return agentTab(result, opts); }],
                  ["advanced", "Advanced options", null, function () { return advancedTab(result, v, opts); }]];
      var reportOpts;
      if (opts.example) {
        reportOpts = Object.assign({}, opts, {tier: "report"});
        var agentOpts = Object.assign({}, opts, {tier: "agent", fixRequestUrl: opts.agentRequestUrl});
        var baseline = Object.assign({}, result, {arms: result.arms.slice(0, 1), recommendation: null});
        defs = [
          ["findings", "Report", null, function () { return findingsTab(baseline, v, reportOpts); }],
          ["agent", "Agent fixes", null, function () { return agentTab(result, agentOpts); }],
          ["advanced", "Advanced", null, function () {
            var advanced = advancedTab(baseline, v, reportOpts);
            advanced.appendChild(disclosure("Agent results and replay evidence", add(el("div", "stack"),
              metrics(result, v, agentOpts), breakdown(result, v, agentOpts), evidenceTab(result))));
            return advanced;
          }]
        ];
      }
      var buttons = defs.map(function (d, i) {
        var b = el("button"); b.type = "button"; b.setAttribute("role", "tab"); b.id = "tab-" + d[0];
        b.appendChild(document.createTextNode(d[1]));
        b.addEventListener("click", function () { select(i); });
        b.addEventListener("keydown", function (e) {
          if (e.key === "ArrowRight" || e.key === "ArrowLeft") { e.preventDefault(); var n = (i + (e.key === "ArrowRight" ? 1 : defs.length - 1)) % defs.length; select(n); buttons[n].focus(); }
        });
        tabs.appendChild(b);
        return b;
      });
      opts.go = function (name) {
        var i = defs.findIndex(function (d) { return d[0] === name; });
        if (i < 0) return;
        select(i);
        var review = panel.querySelector(".fix-review");
        if (review) review.open = true;
        buttons[i].focus();
        tabs.scrollIntoView({ block: "start" });
      };
      panel.setAttribute("role", "tabpanel"); panel.tabIndex = -1;
      function select(i) {
        buttons.forEach(function (b, j) { b.setAttribute("aria-selected", String(i === j)); b.tabIndex = i === j ? 0 : -1; });
        panel.setAttribute("aria-labelledby", buttons[i].id);
        panel.textContent = ""; panel.appendChild(defs[i][3]());
        opts.tab = defs[i][0];
        if (opts.example && (opts.tab === "agent" || location.hash === "#agent" || location.hash === "#evidence")) {
          history.replaceState(null, "", location.pathname + location.search + (opts.tab === "agent" ? "#agent" : ""));
        }
      }
      root.appendChild(add(el("div", "stack"), tabs, panel));
      var start = defs.map(function (d) { return d[0]; }).indexOf(opts.tab || "findings");
      select(start < 0 ? 0 : start);
      return { select: function (name, finding) {
        if (reportOpts) {
          if (openDrawer) openDrawer();
          reportOpts.finding = finding;
        }
        var i = defs.map(function (d) { return d[0]; }).indexOf(name);
        if (i >= 0) select(i);
      } };
    }
  };
})();
