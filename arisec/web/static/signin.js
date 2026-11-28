(function () {
  "use strict";
  var A = window.Arisec, mode = "login", $ = function (id) { return document.getElementById(id); };
  function setMode(m) {
    mode = m;
    $("mode-login").setAttribute("aria-selected", String(m === "login"));
    $("mode-signup").setAttribute("aria-selected", String(m === "signup"));
    $("auth-title").textContent = m === "login" ? "Sign in" : "Create your account";
    $("auth-submit").textContent = m === "login" ? "Sign in" : "Create account";
    $("password").setAttribute("autocomplete", m === "login" ? "current-password" : "new-password");
    $("pw-hint").hidden = m === "login"; $("auth-error").textContent = "";
  }
  $("mode-login").addEventListener("click", function () { setMode("login"); });
  $("mode-signup").addEventListener("click", function () { setMode("signup"); });
  if (location.hash === "#create") setMode("signup");
  $("auth-form").addEventListener("submit", function (e) {
    e.preventDefault();
    var btn = $("auth-submit"); btn.disabled = true; $("auth-error").textContent = "";
    A.api(mode === "login" ? "/api/auth/login" : "/api/auth/signup", { method: "POST", body: { email: $("email").value, password: $("password").value } })
      .then(function () { $("password").value = ""; location.href = "/app"; })
      .catch(function (err) { $("auth-error").textContent = err.message; })
      .then(function () { btn.disabled = false; });
  });
  A.session().then(function (s) { if (s.user) location.href = "/app"; });
})();
