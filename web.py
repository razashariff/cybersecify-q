"""
cybersecify-q web -- local-only security reviewer for Qiskit.

Zero third-party deps (stdlib http.server). Binds 127.0.0.1 only. It never
executes the code under review: it AST-parses it, which does not run it.
A pasted secret is redacted before it is ever echoed back.

  python3 web.py            # then open http://127.0.0.1:8899

Keep local. Not for public hosting without an auth + rate-limit pass.
"""

import json
import os
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cqsec

HOST, PORT = "127.0.0.1", 8899
BAND_CLASS = {"CRIT": "crit", "HIGH": "high", "MED": "med", "LOW": "low"}

PAGE = r"""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>cybersecify-q</title>
<link rel=preconnect href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel=stylesheet>
<style>
:root{--bg:#fff;--surface:#f8fafc;--surface2:#f1f5f9;--border:#e2e8f0;--text:#0f172a;
--text2:#334155;--dim:#64748b;--muted:#94a3b8;--accent:#4f46e5;--accent2:#7c3aed;
--crit:#dc2626;--high:#d97706;--med:#4f46e5;--low:#059669;--info:#64748b;
--mono:ui-monospace,"SF Mono",Menlo,monospace}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text2);font-family:Inter,system-ui,sans-serif;line-height:1.6}
.wrap{max-width:none;padding:0 clamp(20px,4vw,64px)}
header{padding:40px 0 18px;border-bottom:1px solid var(--border)}
.kick{font-size:12px;font-weight:700;letter-spacing:.18em;text-transform:uppercase;color:var(--accent)}
h1{font-size:clamp(28px,4vw,42px);font-weight:800;color:var(--text);letter-spacing:-.02em;margin:8px 0}
.sub{font-size:16px;color:var(--dim);max-width:none}
main{padding:28px 0 60px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:22px}
@media(max-width:900px){.grid{grid-template-columns:1fr}}
label{font-size:12px;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--accent);display:block;margin-bottom:8px}
textarea,input{width:100%;font-family:var(--mono);font-size:13px;border:1px solid var(--border);
border-radius:10px;padding:14px;background:var(--surface);color:var(--text);resize:vertical}
textarea{min-height:320px;white-space:pre}
input{margin-bottom:12px}
.btn{display:inline-block;background:linear-gradient(120deg,var(--accent),var(--accent2));color:#fff;
font-weight:700;padding:12px 26px;border:0;border-radius:10px;margin-top:12px;cursor:pointer;font-size:15px}
.or{font-size:12px;color:var(--muted);margin:14px 0 6px;text-transform:uppercase;letter-spacing:.1em}
#out{margin-top:8px}
.sumline{font-size:15px;color:var(--text);margin-bottom:16px;font-weight:600}
.f{border:1px solid var(--border);border-left:4px solid var(--border);border-radius:12px;
padding:16px 18px;margin-bottom:12px;background:var(--surface)}
.f.crit{border-left-color:var(--crit)}.f.high{border-left-color:var(--high)}
.f.med{border-left-color:var(--med)}.f.low{border-left-color:var(--low)}.f.info{border-left-color:var(--info)}
.f .top{display:flex;justify-content:space-between;gap:12px;align-items:baseline;flex-wrap:wrap}
.f .id{font-family:var(--mono);font-size:12px;color:var(--accent)}
.f .ti{font-size:16px;font-weight:700;color:var(--text)}
.badge{font-size:11px;font-weight:700;padding:3px 10px;border-radius:999px;letter-spacing:.04em}
.badge.crit{background:rgba(220,38,38,.1);color:var(--crit)}
.badge.high{background:rgba(217,119,6,.12);color:var(--high)}
.badge.med{background:rgba(79,70,229,.1);color:var(--med)}
.badge.low{background:rgba(5,150,105,.12);color:var(--low)}
.badge.info{background:var(--surface2);color:var(--info)}
.f .qt{font-size:12px;color:var(--dim);margin-top:2px}
.f .code{font-family:var(--mono);font-size:12px;background:#0f172a;color:#cbd5e1;border-radius:8px;
padding:8px 12px;margin:10px 0;overflow-x:auto;white-space:pre}
.f .why{font-size:13.5px;color:var(--text2)}
.f .fix{font-size:13.5px;color:var(--text2);margin-top:8px;padding-top:8px;border-top:1px dashed var(--border)}
.f .why b,.f .fix b{color:var(--accent);font-weight:700;text-transform:uppercase;font-size:11px;letter-spacing:.08em;margin-right:7px}
.clean{padding:22px;border:1px solid var(--border);border-radius:12px;background:var(--surface);color:var(--low);font-weight:600}
.note{font-size:12px;color:var(--muted);margin-top:18px;line-height:1.5}
</style></head><body>
<header><div class=wrap>
<div class=kick>CyberSecAI &middot; local security review</div>
<h1>cybersecify-q</h1>
<p class=sub>The first security reviewer for Qiskit. Paste a program or point it at a public file. Findings map to the Quantum Kill Chain and are scored on QSS. Your code is parsed, never executed, and never leaves this machine.</p>
</div></header>
<main><div class=wrap>
<div class=grid>
<div>
<label>Qiskit source</label>
<textarea id=code placeholder="from qiskit_ibm_runtime import QiskitRuntimeService, SamplerV2 ..."></textarea>
<div class=or>or fetch a raw file</div>
<input id=url placeholder="https://raw.githubusercontent.com/owner/repo/branch/file.py">
<br><button class=btn onclick=scan()>Review</button>
</div>
<div><label>Findings</label><div id=out><div class=note>No review run yet.</div></div></div>
</div>
<p class=note>Local tool, binds 127.0.0.1 only. Classical issues (generic secrets, TLS, deps) are better caught by Bandit / Semgrep / Snyk; this finds the quantum-specific surface those tools are blind to.</p>
</div></main>
<script>
async function scan(){
  const code=document.getElementById('code').value, url=document.getElementById('url').value.trim();
  const out=document.getElementById('out'); out.innerHTML='<div class=note>Reviewing...</div>';
  let r;
  try{ r=await fetch('/scan',{method:'POST',headers:{'Content-Type':'application/json'},
       body:JSON.stringify({code,url})}); }
  catch(e){ out.innerHTML='<div class=note>request failed</div>'; return; }
  const d=await r.json();
  if(d.error){ out.innerHTML='<div class=note>'+esc(d.error)+'</div>'; return; }
  if(!d.findings.length){ out.innerHTML='<div class=clean>No quantum security findings in this file.</div>'; return; }
  const LBL={CRIT:'CRITICAL',HIGH:'HIGH',MED:'MEDIUM',LOW:'LOW',INFO:'INFORMATIONAL'};
  const c={CRIT:0,HIGH:0,MED:0,LOW:0,INFO:0}; d.findings.forEach(f=>c[f.band]++);
  let html='<div class=sumline>'+d.findings.length+' findings &nbsp; '+
    ['CRIT','HIGH','MED','LOW','INFO'].filter(b=>c[b]).map(b=>LBL[b]+': '+c[b]).join('&nbsp;&nbsp; ')+'</div>';
  d.findings.forEach(f=>{const k=f.band.toLowerCase();
    html+='<div class="f '+k+'"><div class=top><div><span class=id>'+esc(f.rule)+'</span>'+
    '<div class=ti>'+esc(f.title)+'</div><div class=qt>line '+f.line+' &middot; '+esc(f.qt)+'</div></div>'+
    '<span class="badge '+k+'">'+LBL[f.band]+'</span></div>'+
    (f.snippet?'<div class=code>'+esc(f.snippet)+'</div>':'')+
    '<div class=why><b>Risk</b>'+esc(f.why)+'</div>'+
    '<div class=fix><b>Fix</b>'+esc(f.fix)+'</div></div>';});
  out.innerHTML=html;
}
function esc(s){return (s||'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
</script></body></html>"""


class H(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                         "font-src https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, PAGE)
        else:
            self._send(404, "not found", "text/plain")

    def do_POST(self):
        if self.path != "/scan":
            self._send(404, "not found", "text/plain")
            return
        try:
            n = int(self.headers.get("Content-Length", 0))
            if n > 2_000_000:
                raise ValueError("too large")
            req = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            self._send(400, json.dumps({"error": "bad request"}), "application/json")
            return
        code = req.get("code", "")
        url = (req.get("url") or "").strip()
        if url:
            if not url.startswith("https://raw.githubusercontent.com/"):
                self._send(200, json.dumps({"error": "only https://raw.githubusercontent.com/ URLs are allowed"}),
                           "application/json")
                return
            try:
                with urllib.request.urlopen(url, timeout=15) as r:
                    code = r.read(2_000_000).decode("utf-8", "ignore")
            except Exception as e:
                self._send(200, json.dumps({"error": "fetch failed: %s" % e}), "application/json")
                return
        if "OPENQASM" in code[:400]:
            import qasmscan
            findings = qasmscan.scan_qasm(code, "pasted.qasm")
        else:
            findings = cqsec.scan_python(code, "pasted.py")
        cqsec.enrich(findings)
        self._send(200, json.dumps({"findings": findings}), "application/json")


if __name__ == "__main__":
    print("cybersecify-q web on http://%s:%d  (local only, Ctrl-C to stop)" % (HOST, PORT))
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
