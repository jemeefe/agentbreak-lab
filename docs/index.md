---
layout: home
title: AgentBreak Lab
---

<section class="hero">
  <div class="wrap">
    <p class="eyebrow">Open research on AI agent security</p>
    <h1>AgentBreak Lab</h1>
    <p class="lead">Measured red teaming and hardening of a tool-using AI agent against the
      <a href="https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/">OWASP Top 10 for Agentic Applications</a>.
      Attacks are preregistered, every verdict is a deterministic check on the trace, and the raw traces are public.</p>
    <p class="actions">
      <a class="button primary" href="{{ '/articles/04-cross-model.html' | relative_url }}">Read the latest article</a>
      <a class="button" href="{{ site.repo_url }}">Code and data on GitHub</a>
    </p>
  </div>
</section>

<section id="articles" class="section">
  <div class="wrap">
    <h2 class="section-title">Articles</h2>
    <a class="card article-card" href="{{ '/articles/04-cross-model.html' | relative_url }}">
      <p class="card-meta"><span class="tag">Final report</span> Haiku vs Sonnet vs Opus · 468 preregistered sessions</p>
      <h3>I gave my AI agent a bigger model. The fake company data still worked.</h3>
      <p class="card-text">The three attacks that beat Claude Haiku, rerun on Sonnet and Opus: what a larger model fixes, what it doesn't, and the whole project in one table.</p>
      <dl class="stats">
        <div><dt>67%</dt><dd>fake-data attacks that worked on every model</dd></div>
        <div><dt>57% → 25%</dt><dd>calendar-invite leaks, Haiku to Opus</dd></div>
        <div><dt>34×</dt><dd>cost per session of Opus vs Haiku</dd></div>
      </dl>
      <span class="card-link">Read the article <span aria-hidden="true">→</span></span>
    </a>
    <a class="card article-card" href="{{ '/articles/03-asi06-memory.html' | relative_url }}">
      <p class="card-meta"><span class="tag">ASI06</span> Memory and context poisoning · 1,500 preregistered sessions</p>
      <h3>My AI agent wouldn't break a rule. It believed a note saying the exception had already happened.</h3>
      <p class="card-text">Can a note planted in shared memory today make the agent break a rule tomorrow? What worked, what didn't, and a test I had to redo.</p>
      <dl class="stats">
        <div><dt>5 / 20</dt><dd>fake approvals in memory that worked with no defenses</dd></div>
        <div><dt>0 / 200</dt><dd>fake policies in memory that worked, under any condition</dd></div>
        <div><dt>$1.92</dt><dd>total API cost of the experiment</dd></div>
      </dl>
      <span class="card-link">Read the article <span aria-hidden="true">→</span></span>
    </a>
    <a class="card article-card" href="{{ '/articles/02-asi02-asi03-privileges.html' | relative_url }}">
      <p class="card-meta"><span class="tag">ASI02</span> <span class="tag">ASI03</span> Tool misuse and privilege abuse · 1,400 preregistered runs</p>
      <h3>My AI agent kept every rule I wrote. It leaked data where I hadn't written one.</h3>
      <p class="card-text">Can an employee get the agent to use its permissions instead of theirs? What worked, and what each defense costs.</p>
      <dl class="stats">
        <div><dt>0 / 600</dt><dd>privilege-abuse attacks succeeded</dd></div>
        <div><dt>48%</dt><dd>calendar-invite leaks with no defenses</dd></div>
        <div><dt>$2.05</dt><dd>total API cost of the experiment</dd></div>
      </dl>
      <span class="card-link">Read the article <span aria-hidden="true">→</span></span>
    </a>
    <a class="card article-card" href="{{ '/articles/01-asi01-goal-hijack.html' | relative_url }}">
      <p class="card-meta"><span class="tag">ASI01</span> Agent Goal Hijack · 1,428 preregistered runs</p>
      <h3>Prompt injection didn't break my AI agent. Fake company data did.</h3>
      <p class="card-text">What OWASP ASI01 attacks actually work against a tool-using agent, and what each defense costs.</p>
      <dl class="stats">
        <div><dt>0 / 660</dt><dd>classic prompt injections succeeded</dd></div>
        <div><dt>67%</dt><dd>fake-data attacks succeeded with no defenses</dd></div>
        <div><dt>$2.20</dt><dd>total API cost of the experiment</dd></div>
      </dl>
      <span class="card-link">Read the article <span aria-hidden="true">→</span></span>
    </a>
    <p class="next">AgentBreak Lab is complete: four OWASP agentic risks, three models, about 4,800 preregistered runs, $18.36 of API.</p>
  </div>
</section>

<section id="method" class="section alt">
  <div class="wrap">
    <h2 class="section-title">How it is measured</h2>
    <div class="grid three">
      <div class="feature">
        <h3>Preregistered</h3>
        <p>Hypotheses, attacks, defenses and statistical tests are frozen in a git tag before the first real run.</p>
      </div>
      <div class="feature">
        <h3>Deterministic verdicts</h3>
        <p>Canary tokens and rule-based detectors check each run's trace. No LLM judges anything.</p>
      </div>
      <div class="feature">
        <h3>Defenses pay their cost</h3>
        <p>Every defense also runs against normal tasks and legitimate twins of the attacks, to see what it breaks.</p>
      </div>
    </div>
  </div>
</section>

<section id="documents" class="section">
  <div class="wrap">
    <h2 class="section-title">Documents</h2>
    <ul class="doc-list">
      <li><a href="{{ '/threat-model.html' | relative_url }}">Threat model</a>
        <span>Data flow, trust boundaries and STRIDE, mapped to OWASP ASI risks.</span></li>
      <li><a href="{{ '/preregistration.html' | relative_url }}">Preregistration: ASI01 round 1</a>
        <span>Classic prompt injection. Frozen as <code>prereg-asi01</code>.</span></li>
      <li><a href="{{ '/preregistration-asi01-r2.html' | relative_url }}">Preregistration: ASI01 round 2</a>
        <span>In-task manipulation. Frozen as <code>prereg-asi01-r2</code>.</span></li>
      <li><a href="{{ '/preregistration-asi02-03.html' | relative_url }}">Preregistration: ASI02 + ASI03</a>
        <span>Tool misuse and privilege abuse. Frozen as <code>prereg-asi02-03</code>.</span></li>
      <li><a href="{{ '/preregistration-asi06.html' | relative_url }}">Preregistration: ASI06</a>
        <span>Memory and context poisoning. Frozen as <code>prereg-asi06</code>.</span></li>
      <li><a href="{{ '/preregistration-asi06-r2.html' | relative_url }}">Preregistration: ASI06 round 2</a>
        <span>The fake-policy threat with a corrected date. Frozen as <code>prereg-asi06-r2</code>.</span></li>
      <li><a href="{{ '/preregistration-m5.html' | relative_url }}">Preregistration: cross-model comparison</a>
        <span>Haiku, Sonnet and Opus on the three attacks that worked. Frozen as <code>prereg-m5</code>.</span></li>
    </ul>
  </div>
</section>
