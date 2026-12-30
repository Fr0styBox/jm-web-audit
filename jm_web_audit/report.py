"""Self-contained, escaped HTML report; no third-party scripts or requests."""
from html import escape

def render_html(audit):
    d = audit.to_dict()
    score = str(d["score"]) if d["score"] is not None else "—"
    rows = "".join(
        f'<tr><td><span class="status {escape(c.status)}">{escape(c.status.upper())}</span></td>'
        f'<td><strong>{escape(c.title)}</strong><small>{escape(c.detail)}</small></td>'
        f'<td>{escape(c.recommendation or "—")}</td></tr>' for c in audit.checks
    )
    links = "".join(f'<tr><td>{escape(x["url"])}</td><td>{escape(str(x["status"] or "—"))}</td><td>{escape(x["result"])}</td></tr>' for x in audit.links)
    counts = "".join(f'<div class="stat"><b>{v}</b><span>{escape(k.title())}</span></div>' for k,v in d["summary"].items())
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>JM Web Audit Report</title>
<style>
:root{{color-scheme:light;--ink:#182230;--muted:#627084;--line:#e3e8ee}}
*{{box-sizing:border-box}}body{{margin:0;background:#f3f5f8;color:var(--ink);font:15px/1.55 system-ui,sans-serif}}
main{{max-width:1100px;margin:auto;padding:28px 20px 48px}}header{{display:flex;gap:14px;align-items:center;margin-bottom:24px}}
.logo{{background:#132b29;color:#fff;font-weight:800;display:grid;place-items:center;width:46px;height:46px;border-radius:12px}}
.brand{{font-weight:750;font-size:18px}}.muted,small{{color:var(--muted)}}small{{display:block;margin-top:6px}}
.hero{{background:#132b29;color:white;border-radius:20px;padding:28px;display:flex;justify-content:space-between;align-items:center;gap:25px;flex-wrap:wrap}}
h1{{font-size:clamp(22px,4vw,35px);line-height:1.2;margin:0 0 10px;overflow-wrap:anywhere}}.hero p{{margin:0;color:#c4ddd3;overflow-wrap:anywhere}}
.score{{font-size:52px;font-weight:800;line-height:1}}.score span{{font-size:18px;color:#c4ddd3}}.scorelabel{{font-size:13px;color:#c4ddd3}}
.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(95px,1fr));gap:10px;margin:18px 0}}
.stat{{background:white;border:1px solid var(--line);border-radius:13px;padding:12px 16px}}.stat b{{display:block;font-size:24px}}.stat span{{color:var(--muted)}}
.section{{background:white;border:1px solid var(--line);border-radius:16px;padding:20px;margin-top:18px}}h2{{font-size:19px;margin:0 0 14px}}.scroll{{overflow:auto}}
table{{border-collapse:collapse;width:100%;text-align:left}}th,td{{padding:13px 10px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}}th{{font-size:12px;text-transform:uppercase;color:var(--muted)}}tr:last-child td{{border:0}}
.status{{display:inline-block;font-size:11px;font-weight:750;letter-spacing:.03em;padding:4px 8px;border-radius:5px;background:#edf0f3;color:#485466}}
.pass{{background:#d9f3e4;color:#125b3c}}.warn{{background:#fff0d4;color:#865600}}.fail{{background:#ffe0e1;color:#9a2533}}
footer{{color:var(--muted);font-size:13px;margin-top:18px}}@media(max-width:600px){{main{{padding:14px}}.hero,.section{{padding:16px}}td,th{{padding:10px 6px}}}}
@media print{{body{{background:white}}main{{padding:0}}.section,.hero{{break-inside:avoid}}}}
</style></head><body><main>
<header><div class="logo">JM</div><div><div class="brand">JM Web Audit</div><div class="muted">Read-only website analysis</div></div></header>
<div class="hero"><div><h1>{escape(d["target"])}</h1><p>Final URL: {escape(d["final_url"] or "Not reached")}</p><p>UTC: {escape(d["checked_at"])}</p></div><div><div class="score">{score}<span>/100</span></div><div class="scorelabel">Heuristic score</div></div></div>
<div class="stats">{counts}</div>
<section class="section"><h2>Audit findings</h2><div class="scroll"><table><thead><tr><th>Status</th><th>Check</th><th>Recommendation</th></tr></thead><tbody>{rows}</tbody></table></div></section>
<section class="section"><h2>Internal link sample</h2><div class="scroll"><table><thead><tr><th>URL</th><th>HTTP</th><th>Result</th></tr></thead><tbody>{links or '<tr><td colspan="3">No links checked.</td></tr>'}</tbody></table></div></section>
<footer>Snapshot only. Not a vulnerability scan, accessibility certification, or real-device performance test. A high score does not establish security.</footer>
</main></body></html>'''
