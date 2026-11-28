(function () {
  "use strict";
  var A = window.Arisec;
  A.session().then(function (s) { A.tierCards(document.getElementById("tiers"), s.tiers, s.user && s.user.plan); });
})();
