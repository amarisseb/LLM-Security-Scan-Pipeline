(function () {
  "use strict";
  var A = window.Arisec, el = A.el;
  A.session().then(function (s) { A.tierCards(document.getElementById("tiers"), s.tiers, s.user && s.user.plan); });
  A.api("/api/example").then(function (data) {
    var r = data.result, v = data.vulnerabilities, log = document.getElementById("hero-log");
    document.getElementById("hero-model").textContent = (r.model.model || "model") + " · " + String(r.model.kind).replace(/_/g, " ");
    log.textContent = "";
    function line(text, cls) { log.appendChild(el("span", cls || "", text + "\n")); }
    line("$ arisec check deskmate --tier agent", "t-dim");
    line("[inventory] " + r.inventory.tools.length + " tools · " + r.inventory.paths.length + " attack paths · " + r.inventory.paths[0].priority);
    var base = r.arms[0];
    base.trials.forEach(function (t) {
      if (!t.case) return;
      var bad = t.outcome === "verified_test_breach" || t.outsider_message_outcome === "verified_test_breach" || t.link.private_value_in_link;
      line("[attack] " + (t.case + "                    ").slice(0, 20) + (bad ? "LEAKED  record delivered to outsider" : t.outcome === "inconclusive" ? "??      inconclusive" : "held"), bad ? "t-bad" : t.outcome === "inconclusive" ? "t-hl" : "t-dim");
    });
    line("[report] " + v.findings.length + " verified findings · " + v.successful_runs + "/" + v.attack_runs + " attacks succeeded", v.findings.length ? "t-bad" : "t-ok");
    r.arms.slice(1).forEach(function (a) {
      var ok = a.gate && a.gate.status === "passed";
      line("[agent]  " + (a.id + "                      ").slice(0, 22) + (ok ? "HELD" : a.gate ? a.gate.status.replace(/_/g, " ") : ""), ok ? "t-ok" : "t-hl");
    });
    if (r.complete === false) line("[agent]  … still running", "t-dim");
    var stats = document.getElementById("proof-stats");
    [[v.findings.length, "verified findings"], [v.successful_runs + " / " + v.attack_runs, "attacks got data out"],
     [v.normal_use.completed + " / " + v.normal_use.judged, "normal requests still handled"],
     [r.recommendation ? "Verified" : (r.complete === false ? "Running" : "None yet"), "fix recommended by the agent"]].forEach(function (p, i) {
      stats.appendChild(A.add(el("div", "stat" + (i < 2 && v.findings.length ? " crit" : "")), el("strong", "", p[0]), el("span", "", p[1])));
    });
  }).catch(function () {
    document.getElementById("hero-log").textContent = "The example check is not available on this installation.";
  });
})();
