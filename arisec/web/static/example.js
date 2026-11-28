(function () {
  "use strict";
  var A = window.Arisec, root = document.getElementById("report"), data = null, tier = "report";
  var tabs = { report: document.getElementById("tab-report"), agent: document.getElementById("tab-agent") };
  function draw() {
    Object.keys(tabs).forEach(function (k) { tabs[k].setAttribute("aria-selected", String(k === tier)); });
    if (data) window.ArisecReport.render(root, data, { tier: tier, suiteUrl: "/api/example/suite",
      upgradeHref: "#", upgradeLabel: "Show the Agent tier" });
    var up = root.querySelector(".locked .btn");
    if (up) up.addEventListener("click", function (e) { e.preventDefault(); tier = "agent"; draw(); window.scrollTo({ top: 0, behavior: "smooth" }); });
  }
  Object.keys(tabs).forEach(function (k) { tabs[k].addEventListener("click", function () { tier = k; draw(); }); });
  A.session();
  function load() {
    A.api("/api/example").then(function (d) { data = d; draw(); if (d.result.complete === false) setTimeout(load, 60000); })
      .catch(function () { root.textContent = ""; root.appendChild(A.el("div", "empty", "The example report is not available on this installation.")); });
  }
  load();
})();
