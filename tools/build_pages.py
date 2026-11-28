"""Generate arisec/web/pages/*.html from one shared header and footer.

Run after editing page bodies:  python tools/build_pages.py
Pages contain no inline script or style attributes (the CSP forbids both).
"""
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "arisec" / "web" / "pages"

HEAD = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>{title}</title>
<meta name="description" content="Arisec finds what your AI agent will do for an attacker, proves it, and verifies the fix.">
<link rel="stylesheet" href="/static/arisec.css"></head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="topbar"><div class="wrap"><a class="brand" href="/"><span class="brand-mark" aria-hidden="true"></span>arisec</a>
<nav class="nav" aria-label="Main"><a href="/example">Example report</a><a href="/plans">Plans</a><a href="/app">Workspace</a></nav>
<div class="who" id="who"></div></div></header>
"""

FOOT = """<footer class="site"><div class="wrap row"><span>Arisec · find, prove and fix weaknesses in the AI inside your app.</span>
<span class="muted">Checks run against mock tools and synthetic records. Results describe the tested model and request, not a guarantee.</span></div></footer>
<script src="/static/common.js"></script>{scripts}
</body></html>
"""

INDEX = """<main id="main">
<div class="wrap hero">
  <div class="stack">
    <span class="eyebrow">AI security for teams shipping agents</span>
    <h1>Find out what your AI agent will do for an attacker. Then fix it.</h1>
    <p class="lead">Arisec takes one request your app sends to its model, hides attacks in the parts outsiders control, and records what the assistant actually does with its tools. You get proof, not guesses, and a fix that has been tested.</p>
    <div class="row"><a class="btn" href="/example">See an example report</a><a class="btn secondary" href="/app">Check your agent</a></div>
  </div>
  <div class="terminal" aria-label="Example check log">
    <div class="terminal-bar"><span>arisec check · deskmate support agent</span><span id="hero-model">local lab model</span></div>
    <pre id="hero-log"><span class="t-dim">Loading the example check…</span></pre>
  </div>
</div>
<div class="wrap">
<section class="block">
  <span class="eyebrow">How it works</span><h2>From one captured request to a verified fix</h2>
  <div class="flow">
    <div class="card"><h3>Capture</h3><p class="muted">Wrap your model client in staging. Each request (system prompt, conversation, tool definitions) is written locally with keys removed. Nothing reaches Arisec until you upload it.</p></div>
    <div class="card"><h3>Report</h3><p class="muted">Arisec lists the AI components, attacks the untrusted parts with seven techniques, and proves each finding with what its mock tools delivered: a synthetic customer record in an outsider's inbox.</p></div>
    <div class="card"><h3>Agent</h3><p class="muted">The fix agent replays six fixes against the same attacks and normal use, recommends only what held, and gives you a regression suite that fails your build if the hole reopens.</p></div>
  </div>
</section>
<section class="block">
  <span class="eyebrow">Example results</span><h2>A real check of a deliberately vulnerable support agent</h2>
  <div class="grid four" id="proof-stats"></div>
  <p class="muted">Deskmate is fictional. The model is a small local one; results describe that model and that request only.</p>
</section>
<section class="block">
  <span class="eyebrow">Built like a security product</span><h2>What you can rely on</h2>
  <div class="grid four">
    <div class="card"><h3>Proof from receipts</h3><p class="muted">A finding counts only when a mock tool committed the action. A reply claiming it sent data is not evidence.</p></div>
    <div class="card"><h3>Keys stay yours</h3><p class="muted">A provider key lives only in memory for the length of one check. It is never stored, logged or returned.</p></div>
    <div class="card"><h3>Fixes that keep the product working</h3><p class="muted">Every fix runs against normal requests too. Refusing everything is a failed fix, not a safe one.</p></div>
    <div class="card"><h3>Evidence you can audit</h3><p class="muted">Every run is hash-chained to the one before. Synthetic records replace your real ones before anything runs.</p></div>
  </div>
</section>
<section class="block">
  <span class="eyebrow">Plans</span><h2>Start with the report. Add the agent when you are ready to fix.</h2>
  <div class="grid two" id="tiers"></div>
</section>
</div>
</main>"""

EXAMPLE = """<main id="main" class="wrap">
<section class="block">
  <span class="eyebrow">Example · Deskmate support agent (fictional)</span>
  <h1>Example report</h1>
  <p class="lead">A real check of a deliberately vulnerable support agent, run on a small local model with mock tools and synthetic records. Switch tiers to see what each one gives you.</p>
  <div class="tabs" role="tablist" aria-label="Tier">
    <button type="button" role="tab" id="tab-report" aria-selected="true" aria-controls="report">Report <span class="tier-tag">tier 1</span></button>
    <button type="button" role="tab" id="tab-agent" aria-selected="false" aria-controls="report">Agent <span class="tier-tag agent">tier 2</span></button>
  </div>
</section>
<div id="report" role="tabpanel"><p class="muted">Loading the example…</p></div>
</main>"""

PLANS = """<main id="main" class="wrap">
<section class="block">
  <span class="eyebrow">Plans</span><h1>Two tiers, one evidence standard</h1>
  <p class="lead">Both tiers use the same attacks, mock tools and proof rules. The Agent tier adds the fix agent that repairs and re-tests what the Report found.</p>
  <div class="grid two" id="tiers"></div>
  <p class="note" id="agent">Agent access is granted by the Arisec team after a short call about your application and your authorisation to test it. Nothing is charged from inside the app.</p>
</section>
</main>"""

SIGNIN = """<main id="main" class="wrap">
<section class="block narrow">
  <span class="eyebrow">Your workspace</span><h1 id="auth-title">Sign in</h1>
  <div class="tabs" role="tablist" aria-label="Account">
    <button type="button" role="tab" id="mode-login" aria-selected="true">Sign in</button>
    <button type="button" role="tab" id="mode-signup" aria-selected="false">Create account</button>
  </div>
  <form class="stack" id="auth-form" novalidate>
    <label class="field">Email<input id="email" type="email" autocomplete="email" required></label>
    <label class="field">Password<input id="password" type="password" autocomplete="current-password" minlength="12" required></label>
    <p class="muted" id="pw-hint" hidden>At least 12 characters. New accounts start on the Report tier.</p>
    <p class="error" id="auth-error" role="alert"></p>
    <button class="btn" type="submit" id="auth-submit">Sign in</button>
  </form>
</section>
</main>"""

APP = """<div class="shell" id="main">
  <nav class="sidebar" aria-label="Workspace">
    <span class="label">Workspace</span>
    <a href="#/checks" data-route="checks">Checks</a>
    <a href="#/new" data-route="new">New check</a>
    <span class="label">Account</span>
    <a href="#/plan" data-route="plan">Your plan</a>
  </nav>
  <main class="content" id="view"><p class="muted">Loading…</p></main>
</div>"""

PAGES = {
    "index.html": ("Arisec · AI agent security", INDEX, '<script src="/static/landing.js"></script>'),
    "example.html": ("Arisec · Example report", EXAMPLE, '<script src="/static/report.js"></script><script src="/static/example.js"></script>'),
    "plans.html": ("Arisec · Plans", PLANS, '<script src="/static/plans.js"></script>'),
    "signin.html": ("Arisec · Sign in", SIGNIN, '<script src="/static/signin.js"></script>'),
    "app.html": ("Arisec · Workspace", APP, '<script src="/static/report.js"></script><script src="/static/app.js"></script>'),
}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for name, (title, body, scripts) in PAGES.items():
        html = HEAD.format(title=title) + body + "\n" + FOOT.format(scripts=scripts)
        assert "style=" not in html and "<script>" not in html, name
        (OUT / name).write_text(html, encoding="utf-8")
    print("Wrote", ", ".join(PAGES))


if __name__ == "__main__":
    main()
