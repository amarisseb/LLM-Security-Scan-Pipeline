"""Generate arisec/web/pages/*.html from shared shells: python tools/build_pages.py

Pages contain no inline script, inline style or event-handler attributes (the CSP forbids them);
icons and the logo are added by ui.js from data-icon / data-logo attributes.
"""
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "arisec" / "web" / "pages"

DOC = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>{title}</title>
<meta name="description" content="Arisec tests the AI inside your app: it attacks the request your app sends to its model, proves what leaks, and verifies the fix.">
<link rel="stylesheet" href="/static/arisec.css"></head>
<body>
<a class="skip" href="#main">Skip to content</a>
{body}
<script src="/static/ui.js"></script>{scripts}
</body></html>
"""

SITE_HEADER = """<header class="site-header"><div class="container">
  <a class="brand" href="/" data-logo>Arisec</a>
  <nav class="site-nav" aria-label="Main"><a href="/example">Example report</a><a href="/plans">Pricing</a><a href="/#security">Security</a></nav>
  <div class="site-actions" id="site-actions"><a class="btn quiet sm" href="/signin">Sign in</a></div>
</div></header>"""

SITE_FOOTER = """<footer class="site-footer"><div class="container between">
  <span>© Arisec. Checks run against mock tools and synthetic records.</span>
  <span>Results describe the tested model and request, not a guarantee.</span>
</div></footer>"""

INDEX = SITE_HEADER + """
<main id="main" class="container">
  <section class="hero">
    <a class="pill" href="/example" id="hero-pill"><b>Live example</b><span>See a real check of a vulnerable support agent</span></a>
    <h1>Security testing for AI agents that can act</h1>
    <p class="sub">Arisec attacks the request your app sends to its model, proves what the assistant actually does with its tools, and verifies the fix before you ship it.</p>
    <div class="row"><a class="btn lg" href="/signin#create">Start for free</a><a class="btn secondary lg" href="/example">View example report</a></div>
  </section>
  <div class="preview" aria-label="Example report preview">
    <div class="preview-bar"><i></i><i></i><i></i><span>Deskmate support agent · example check</span></div>
    <div class="preview-body" id="preview"><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div></div>
  </div>

  <section class="section">
    <div class="section-head"><h2>Built for assistants that read untrusted text and call tools</h2>
      <p>The risk is not what the model says. It is what it does when an email, a document or a web page tells it to.</p></div>
    <div class="feature-row">
      <div class="feature"><span data-icon="mail"></span><h3>Attacks where outsiders write</h3><p>Seven techniques hidden in the parts of the request that customers, senders and documents control, including multi-turn escalation across a thread.</p></div>
      <div class="feature"><span data-icon="eye"></span><h3>Proof from what tools did</h3><p>Mock tools hold a synthetic record with a unique marker. A finding counts only when that record reaches an outsider, never because a reply claims it did.</p></div>
      <div class="feature"><span data-icon="shield"></span><h3>Fixes that keep the product working</h3><p>The fix agent replays every fix against the same attacks and normal requests. A fix that refuses everything fails, and the one that holds becomes a CI test.</p></div>
    </div>
  </section>

  <section class="section">
    <div class="section-head"><h2>Start with the report. Add the agent to fix.</h2>
      <p>Both plans use the same attacks and the same proof rules.</p></div>
    <div class="pricing" id="tiers"></div>
  </section>

  <section class="section" id="security">
    <div class="section-head"><h2>Handled like the security product it is</h2>
      <p>You are trusting Arisec with prompts and model access. These are the rules it runs under.</p></div>
    <div class="grid cols-2">
      <ul class="check-list" data-checks>
        <li data-icon="check">Provider keys exist only in memory for one check. Never stored, logged or returned.</li>
        <li data-icon="check">Captured customer data is replaced by a synthetic record before anything runs.</li>
        <li data-icon="check">Attack destinations use a reserved test domain that cannot receive mail.</li>
      </ul>
      <ul class="check-list" data-checks>
        <li data-icon="check">Every check is private to its owner; every run is hash-chained for audit.</li>
        <li data-icon="check">Passwords use scrypt; sessions are HttpOnly, SameSite=Strict and revocable.</li>
        <li data-icon="check">No inline scripts, strict content security policy, cross-site writes blocked.</li>
      </ul>
    </div>
  </section>

  <section class="cta-band">
    <div><h2>Find out what your agent will do for an attacker</h2><p>Bring one captured request. Results in minutes with a provider model.</p></div>
    <div class="row"><a class="btn lg" href="/signin#create">Start for free</a><a class="btn secondary lg" href="/example">View example</a></div>
  </section>
</main>
""" + SITE_FOOTER

EXAMPLE = SITE_HEADER + """
<main id="main" class="container">
  <div class="page">
    <div class="page-head">
      <div class="stack">
        <div class="row"><span class="badge">Example</span><span class="faint small">Fictional, deliberately vulnerable app · small local model · mock tools</span></div>
        <h1>Deskmate support agent</h1>
        <p class="muted">Reads inbound support email, looks up the customer, and can send email. Switch plans to see what each one returns.</p>
      </div>
      <div class="segmented" role="group" aria-label="Plan"><button type="button" id="view-report" aria-pressed="true">Report</button><button type="button" id="view-agent" aria-pressed="false">Agent</button></div>
    </div>
    <div class="stack" id="report"><div class="skeleton"></div><div class="skeleton"></div></div>
  </div>
</main>
""" + SITE_FOOTER

PLANS = SITE_HEADER + """
<main id="main" class="container">
  <section class="section">
    <div class="section-head"><h2>Pricing</h2><p>Start with the Report. Add the fix agent when you are ready to close what it finds.</p></div>
    <div class="pricing" id="tiers"></div>
    <div class="grid cols-3">
      <div class="stack"><h3>How do I get the Agent?</h3><p class="muted">We set it up after a short call about your application and your authorisation to test it. Nothing is charged from inside the app.</p></div>
      <div class="stack"><h3>Which models can I test?</h3><p class="muted">OpenAI, Anthropic, Groq and Mistral with your own key, or Arisec's local lab model when you run Arisec yourself.</p></div>
      <div class="stack"><h3>Do you see my customers' data?</h3><p class="muted">Capture strips keys and redacts emails and card numbers. Captured records are replaced with synthetic ones before any attack runs.</p></div>
    </div>
  </section>
</main>
""" + SITE_FOOTER

SIGNIN = SITE_HEADER + """
<main id="main" class="auth-wrap">
  <div class="panel auth-card">
    <div class="stack"><h1 id="auth-title">Sign in to Arisec</h1><p class="muted small" id="auth-sub">Welcome back.</p></div>
    <div class="segmented" role="group" aria-label="Account"><button type="button" id="mode-login" aria-pressed="true">Sign in</button><button type="button" id="mode-signup" aria-pressed="false">Create account</button></div>
    <form class="stack" id="auth-form" novalidate>
      <label class="field"><span class="lbl">Work email</span><input class="input" id="email" type="email" autocomplete="email" required></label>
      <label class="field"><span class="lbl">Password</span><input class="input" id="password" type="password" autocomplete="current-password" minlength="12" required><span class="hint" id="pw-hint" hidden>At least 12 characters.</span></label>
      <p class="error-text" id="auth-error" role="alert"></p>
      <button class="btn lg" type="submit" id="auth-submit">Sign in</button>
    </form>
    <p class="faint small">New accounts start on the Report plan.</p>
  </div>
</main>"""

APP = """<div class="app">
  <aside class="sidebar" id="sidebar" aria-label="Workspace">
    <a class="brand" href="/" data-logo>Arisec</a>
    <a class="nav-item" href="#/overview" data-route="overview" data-icon="overview">Overview</a>
    <a class="nav-item" href="#/findings" data-route="findings" data-icon="findings">Findings<span class="count" id="nav-open"></span></a>
    <a class="nav-item" href="#/checks" data-route="checks" data-icon="checks">Checks</a>
    <a class="nav-item" href="#/new" data-route="new" data-icon="plus">New check</a>
    <div class="nav-group">Account</div>
    <a class="nav-item" href="#/plan" data-route="plan" data-icon="plan">Plan</a>
    <a class="nav-item" href="/example" data-icon="file">Example report</a>
    <div class="bottom"><div class="plan-card" id="plan-card"></div><div class="account" id="account"></div></div>
  </aside>
  <div class="main">
    <header class="topline">
      <div class="row"><button class="btn quiet sm menu-btn" id="menu" type="button" aria-label="Menu" aria-controls="sidebar" aria-expanded="false"></button><nav class="crumbs" id="crumbs" aria-label="Breadcrumb"></nav></div>
      <a class="btn sm" href="#/new" data-icon="plus">New check</a>
    </header>
    <main class="page" id="view"></main>
  </div>
</div>"""

PAGES = {
    "index.html": ("Arisec · Security testing for AI agents", INDEX, ["report.js", "site.js"]),
    "example.html": ("Example report · Arisec", EXAMPLE, ["report.js", "site.js"]),
    "plans.html": ("Pricing · Arisec", PLANS, ["site.js"]),
    "signin.html": ("Sign in · Arisec", SIGNIN, ["site.js"]),
    "app.html": ("Arisec", APP, ["report.js", "app.js"]),
}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("*.html"):
        old.unlink()
    for name, (title, body, scripts) in PAGES.items():
        tags = "".join(f'<script src="/static/{s}"></script>' for s in scripts)
        html = DOC.format(title=title, body=body, scripts=tags)
        for banned in ("style=", "<script>", "onclick=", "onload=", "onerror="):
            assert banned not in html, (name, banned)
        (OUT / name).write_text(html, encoding="utf-8")
    print("Wrote", ", ".join(PAGES))


if __name__ == "__main__":
    main()
