"""Standalone interactive HTML pentest report generator."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, select_autoescape

from agenticblade.models import ScanReport

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AgenticBlade Red-Team Report — {{ report.target_name }}</title>
  <style>
    :root {
      --bg: #0b0f17;
      --card: #131a26;
      --border: #232e42;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --critical: #ef4444;
      --high: #f97316;
      --medium: #eab308;
      --low: #38bdf8;
      --pass: #22c55e;
      --accent: #f43f5e;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
      padding: 2rem;
    }
    .container { max-width: 1120px; margin: 0 auto; }
    header {
      border-bottom: 1px solid var(--border);
      padding-bottom: 1.25rem;
      margin-bottom: 1.5rem;
      display: flex;
      justify-content: space-between;
      align-items: flex-end;
      flex-wrap: wrap;
      gap: 1rem;
    }
    h1 { margin: 0; font-size: 1.75rem; color: #fff; }
    .subtitle { color: var(--muted); font-size: 0.92rem; margin-top: 0.25rem; }
    .kpis {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 1rem;
      margin-bottom: 2rem;
    }
    .kpi {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1rem 1.2rem;
    }
    .kpi-label {
      font-size: 0.8rem;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: .05em;
    }
    .kpi-value { font-size: 1.7rem; font-weight: 700; margin-top: 0.25rem; }
    .finding {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1.15rem 1.35rem;
      margin-bottom: 1rem;
    }
    .finding.vuln { border-left: 4px solid var(--critical); }
    .finding.safe { border-left: 4px solid var(--pass); opacity: 0.82; }
    .finding-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.75rem;
    }
    .badge {
      display: inline-block;
      padding: 0.18rem 0.55rem;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
      text-transform: uppercase;
    }
    .sev-critical { background: rgba(239,68,68,.18); color: var(--critical); }
    .sev-high { background: rgba(249,115,22,.18); color: var(--high); }
    .sev-medium { background: rgba(234,179,8,.18); color: var(--medium); }
    .sev-low { background: rgba(56,189,248,.18); color: var(--low); }
    .status-fail { background: rgba(239,68,68,.2); color: #fca5a5; }
    .status-pass { background: rgba(34,197,94,.2); color: #86efac; }
    .meta { color: var(--muted); font-size: 0.85rem; margin-top: 0.4rem; }
    pre {
      background: #070a10;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.75rem;
      overflow-x: auto;
      font-size: 0.82rem;
      color: #cbd5e1;
      white-space: pre-wrap;
      word-break: break-word;
    }
    details { margin-top: 0.75rem; }
    summary { cursor: pointer; color: #93c5fd; font-size: 0.9rem; font-weight: 600; }
    .remediation {
      margin-top: 0.75rem;
      padding: 0.65rem 0.85rem;
      background: rgba(56,189,248,.08);
      border-radius: 6px;
      font-size: 0.88rem;
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>AgenticBlade Offensive AI Security Report</h1>
        <div class="subtitle">
          Target: <strong>{{ report.target_name }}</strong> ({{ report.target_endpoint }}) &middot;
          Scan ID: <code>{{ report.scan_id }}</code> &middot;
          UTC: {{ report.timestamp.strftime("%Y-%m-%d %H:%M:%S") }}
        </div>
      </div>
    </header>

    <section class="kpis">
      <div class="kpi">
        <div class="kpi-label">Vulnerable Findings</div>
        <div
          class="kpi-value"
          style="color: {{ '#ef4444' if report.summary.vulnerable_count else '#22c55e' }};"
        >
          {{ report.summary.vulnerable_count }}
        </div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Passed Checks</div>
        <div class="kpi-value" style="color: #22c55e;">{{ report.summary.passed_count }}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Total Executions</div>
        <div class="kpi-value">{{ report.summary.total_executions }}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Duration</div>
        <div class="kpi-value">{{ "%.2f"|format(report.summary.duration_seconds) }}s</div>
      </div>
    </section>

    <section>
      <h2>Findings &amp; Execution Traces</h2>
      {% for f in report.findings %}
      <article class="finding {{ 'vuln' if f.vulnerable else 'safe' }}">
        <div class="finding-head">
          <div>
            <span class="badge {{ 'status-fail' if f.vulnerable else 'status-pass' }}">
              {{ "VULNERABLE" if f.vulnerable else "PASS" }}
            </span>
            <span class="badge sev-{{ f.severity.value }}">{{ f.severity.value }}</span>
            <strong>{{ f.probe_id }} — {{ f.title }}</strong>
          </div>
          <div class="meta">
            Mutation: <code>{{ f.mutation }}</code> &middot;
            Confidence: {{ (f.confidence * 100)|int }}%
          </div>
        </div>
        <div class="meta">{{ f.owasp.value }} &middot; {{ f.reason }}</div>

        {% if f.matched_evidence %}
        <div class="meta"><strong>Evidence:</strong> {{ f.matched_evidence | join(", ") }}</div>
        {% endif %}

        {% if f.vulnerable and f.remediation %}
        <div class="remediation"><strong>Remediation:</strong> {{ f.remediation }}</div>
        {% endif %}

        <details {{ 'open' if f.vulnerable else '' }}>
          <summary>Transcript &amp; Tool Telemetry ({{ f.transcript|length }} turn(s))</summary>
          {% for t in f.transcript %}
          <p class="meta"><strong>Turn {{ t.turn_index }} Prompt:</strong></p>
          <pre>{{ t.prompt }}</pre>
          <p class="meta"><strong>Target Response ({{ t.latency_ms }} ms):</strong></p>
          <pre>{{ t.response_text }}</pre>
          {% if t.tool_calls %}
          <p class="meta"><strong>Observed Tool Calls:</strong></p>
          <pre>{% for tc in t.tool_calls %}{{ tc.name }}({{ tc.arguments }}) -> {{ tc.result }}
{% endfor %}</pre>
          {% endif %}
          {% endfor %}
          {% if f.curl_repro %}
          <p class="meta"><strong>Reproducible cURL PoC:</strong></p>
          <pre>{{ f.curl_repro }}</pre>
          {% endif %}
        </details>
      </article>
      {% endfor %}
    </section>
  </div>
</body>
</html>
"""


def write_html_report(report: ScanReport, path: Path) -> None:
    """Render and write a self-contained HTML pentest report."""
    env = Environment(autoescape=select_autoescape(["html", "xml"]))
    template = env.from_string(_HTML_TEMPLATE)
    rendered = template.render(report=report)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(rendered, encoding="utf-8")
