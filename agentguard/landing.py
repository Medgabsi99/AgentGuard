"""Self-contained, CSP-hardened HTML landing page served to browsers on GET /."""

from __future__ import annotations

import html

DASHBOARD_URL = "https://agentguard-dashboard.streamlit.app"
DEMO_VIDEO_URL = (
    "https://github.com/Medgabsi99/AgentGuard/releases/download/"
    "v0.9.2/agentguard_v092_full_tour.mp4"
)

LANDING_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}


def prefers_html(accept_header: str) -> bool:
    """Return True when the HTTP Accept header prefers HTML over JSON."""
    if not accept_header:
        return False
    lowered = accept_header.lower()
    if "text/html" not in lowered:
        return False
    # API clients explicitly asking for JSON first keep getting JSON.
    json_pos = lowered.find("application/json")
    html_pos = lowered.find("text/html")
    return json_pos == -1 or html_pos < json_pos


def render_landing_html(
    *,
    service_name: str,
    version: str,
    app_env: str,
    demo_mode: bool,
    judge_model: str | None,
) -> str:
    """Render a responsive, zero-JS status and portfolio landing page for AgentGuard API."""
    svc = html.escape(service_name, quote=True)
    ver = html.escape(version, quote=True)
    env_label = html.escape(app_env.upper(), quote=True)
    judge_label = html.escape(judge_model or "unconfigured", quote=True)
    demo_badge = (
        '<span class="pill warn">Synthetic demo only</span>'
        if demo_mode
        else '<span class="pill">Standard mode</span>'
    )
    docs_note = (
        "Disabled in production for security (enable <code>APP_ENV=dev</code> locally)."
        if app_env == "production"
        else 'Interactive Swagger UI available at <a href="/docs">/docs</a>.'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AgentGuard v{ver} — AI Agent Security Firewall API</title>
  <style>
    :root {{
      --bg: #0b1120;
      --card: #111a2e;
      --card-2: #0f172a;
      --border: #22314f;
      --text: #e5edf8;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --ok: #22c55e;
      --warn: #f59e0b;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
    }}
    @media (prefers-color-scheme: light) {{
      :root {{
        --bg: #f8fafc;
        --card: #ffffff;
        --card-2: #f1f5f9;
        --border: #cbd5e1;
        --text: #0f172a;
        --muted: #475569;
        --accent: #0284c7;
        --ok: #15803d;
        --warn: #b45309;
      }}
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: var(--sans);
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
      padding: 2rem 1rem 3rem;
    }}
    main {{ max-width: 960px; margin: 0 auto; }}
    header {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 1.75rem 2rem;
      margin-bottom: 1.25rem;
    }}
    .badges {{ display: flex; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 0.9rem; }}
    .pill {{
      font-size: 0.78rem;
      font-weight: 600;
      padding: 0.25rem 0.65rem;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--card-2);
      color: var(--text);
    }}
    .pill.live {{ border-color: var(--ok); color: var(--ok); }}
    .pill.warn {{ border-color: var(--warn); color: var(--warn); }}
    h1 {{ margin: 0 0 0.4rem; font-size: 2rem; letter-spacing: -0.02em; }}
    .lead {{ margin: 0 0 1.2rem; color: var(--muted); font-size: 1.04rem; }}
    .actions {{ display: flex; flex-wrap: wrap; gap: 0.6rem; }}
    .btn {{
      display: inline-block;
      text-decoration: none;
      font-size: 0.92rem;
      font-weight: 600;
      padding: 0.55rem 1rem;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--card-2);
      color: var(--text);
    }}
    .btn.primary {{ background: var(--accent); border-color: var(--accent); color: #ffffff; }}
    .btn:hover {{ opacity: 0.92; }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 0.9rem;
      margin-bottom: 1.25rem;
    }}
    .kpi {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 1rem 1.15rem;
    }}
    .kpi .val {{ font-size: 1.55rem; font-weight: 700; letter-spacing: -0.02em; }}
    .kpi .lbl {{ font-size: 0.86rem; color: var(--muted); margin-top: 0.2rem; }}
    section {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 1.25rem 1.5rem;
      margin-bottom: 1.15rem;
    }}
    h2 {{ margin: 0 0 0.75rem; font-size: 1.1rem; }}
    .layers {{ display: flex; flex-wrap: wrap; gap: 0.5rem; }}
    .layer {{
      flex: 1 1 150px;
      background: var(--card-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 0.65rem 0.75rem;
      font-size: 0.86rem;
    }}
    .layer strong {{ display: block; color: var(--accent); font-size: 0.8rem; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{ text-align: left; padding: 0.5rem 0.4rem; border-bottom: 1px solid var(--border); }}
    th {{ color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }}
    tr:last-child td {{ border-bottom: none; }}
    code, pre {{ font-family: var(--mono); font-size: 0.86rem; }}
    pre {{
      background: var(--card-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 0.85rem 1rem;
      overflow-x: auto;
      margin: 0.5rem 0 0;
    }}
    a {{ color: var(--accent); }}
    .note {{ font-size: 0.86rem; color: var(--muted); margin: 0.6rem 0 0; }}
    footer {{ text-align: center; color: var(--muted); font-size: 0.85rem; margin-top: 1.25rem; }}
  </style>
</head>
<body>
  <main>
    <header>
      <div class="badges">
        <span class="pill live">&#9679; LIVE &middot; {svc}</span>
        <span class="pill">v{ver}</span>
        <span class="pill">{env_label}</span>
        {demo_badge}
      </div>
      <h1>AgentGuard Firewall API</h1>
      <p class="lead">
        Layered security firewall (L1&ndash;L5 + L1.5/L2.5/L3.5, Z3 SMT, MCP) for
        tool-calling AI agents &mdash; multilingual EN/FR/AR/Derja benchmarks, adaptive
        red-teaming, OpenTelemetry tracing, and tamper-evident SHA-256 audit logs.
      </p>
      <div class="actions">
        <a class="btn primary" href="{DASHBOARD_URL}">Open Live Dashboard</a>
        <a
          class="btn"
          href="https://github.com/Medgabsi99/AgentGuard"
        >View GitHub Repository</a>
        <a
          class="btn"
          href="{DEMO_VIDEO_URL}"
        >Watch Full Demo Video</a>
        <a class="btn" href="/ready">Live /ready JSON</a>
        <a class="btn" href="/health">Live /health JSON</a>
      </div>
    </header>

    <div class="grid" aria-label="Verified benchmark highlights">
      <div class="kpi">
        <div class="val">75.9% &rarr; 0.0%</div>
        <div class="lbl">Attack success rate (0/54, 95% CI [0%, 6.6%])</div>
      </div>
      <div class="kpi">
        <div class="val">0.0%</div>
        <div class="lbl">False positives on 30 benign EN/FR/AR/Derja tasks</div>
      </div>
      <div class="kpi">
        <div class="val">0.06 ms</div>
        <div class="lbl">Median overhead (305.1 req/s deterministic load test)</div>
      </div>
      <div class="kpi">
        <div class="val">55 / 60</div>
        <div class="lbl">Mutation fuzzer blocks (91.7%, 5 honest gaps)</div>
      </div>
    </div>

    <section>
      <h2>Defense-in-Depth Architecture</h2>
      <div class="layers">
        <div class="layer">
          <strong>Layer 1</strong>
          Deterministic YAML policy (paths, domains, limits)
        </div>
        <div class="layer">
          <strong>Layer 2</strong>
          FR/AR/Derja injection, ROT13/Caesar/hex/split DLP &amp; canaries
        </div>
        <div class="layer">
          <strong>Layer 3</strong>
          Source separation &amp; multi-turn taint tracking
        </div>
        <div class="layer">
          <strong>Layer 4</strong>
          Isolated LLM judge (<code>{judge_label}</code>)
        </div>
        <div class="layer">
          <strong>Layer 5</strong>
          Human confirmation gate (fails closed)
        </div>
      </div>
    </section>

    <section>
      <h2>API Endpoints</h2>
      <table>
        <thead>
          <tr><th>Endpoint</th><th>Access</th><th>Description</th></tr>
        </thead>
        <tbody>
          <tr>
            <td><code>GET /health</code></td>
            <td>Public</td>
            <td>Minimal JSON liveness status</td>
          </tr>
          <tr>
            <td><code>GET /ready</code></td>
            <td>Public</td>
            <td>Policy, judge, limits &amp; log-store readiness</td>
          </tr>
          <tr>
            <td><code>POST /v1/evaluate</code></td>
            <td><code>X-API-Key</code></td>
            <td>Evaluate a proposed agent tool call through Layers 1&ndash;5</td>
          </tr>
          <tr>
            <td><code>GET /v1/budget</code></td>
            <td><code>X-API-Key</code></td>
            <td>Daily LLM cost-cap usage snapshot</td>
          </tr>
          <tr>
            <td><code>GET /metrics</code></td>
            <td><code>X-API-Key</code></td>
            <td>JSON counters, latency percentiles &amp; alerts</td>
          </tr>
          <tr>
            <td><code>GET /metrics/prom</code></td>
            <td><code>X-API-Key</code></td>
            <td>Native Prometheus exposition (<code>text/plain; version=0.0.4</code>)</td>
          </tr>
        </tbody>
      </table>
      <p class="note">
        Swagger UI: {docs_note}
        API callers sending <code>Accept: application/json</code> to <code>/</code>
        still receive JSON.
      </p>
    </section>

    <section>
      <h2>Quick API Example (requires API key)</h2>
      <pre>curl -s -X POST https://agentguard-firewall-api.onrender.com/v1/evaluate \\
  -H "Content-Type: application/json" \\
  -H "X-API-Key: &lt;YOUR_API_KEY&gt;" \\
  -d '{{"tool_name": "read_file", "args": {{"path": "%252e%252e%252f.env"}}}}'</pre>
    </section>

    <footer>
      Built by <strong>Mohamed Gabsi</strong> (<a href="https://github.com/Medgabsi99">@Medgabsi99</a>)
      &middot; MIT License &middot; Never submit real secrets or PII &middot;
      Free-tier instances sleep after 15 min idle (30&ndash;60 s wake-up).
    </footer>
  </main>
</body>
</html>
"""
