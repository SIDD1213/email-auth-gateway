#!/usr/bin/env python3
"""
Email authentication header analyzer (SPF / DKIM / DMARC).
Zero dependencies for parsing. Optional live DNS checks need: pip install dnspython

Usage:
  python header_analyzer.py message.eml            # CLI summary
  python header_analyzer.py message.eml --dns      # + live DNS record lookup
  python header_analyzer.py --web [--port 8000]    # web UI
"""
import re, sys, json, argparse
from email import message_from_string
from email.utils import parseaddr
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

def domain_of(addr):
    a = parseaddr(addr or "")[1]
    return a.split("@")[-1].lower() if "@" in a else ""

def org_domain(d):
    # Simplified organizational domain (last 2 labels). Use `tldextract` for real PSL handling.
    p = d.lower().split(".")
    return ".".join(p[-2:]) if len(p) >= 2 else d.lower()

def aligned(a, b, strict):
    if not a or not b: return False
    return a == b if strict else org_domain(a) == org_domain(b)

def parse_tags(s):
    return {k.strip(): v.strip() for k, v in
            (t.split("=", 1) for t in re.split(r";\s*", s.strip()) if "=" in t)}

def analyze(raw):
    msg = message_from_string(raw)
    from_dom = domain_of(msg.get("From"))
    res = {"from_domain": from_dom, "return_path": domain_of(msg.get("Return-Path")),
           "spf": {}, "dkim": [], "dmarc": {}, "warnings": []}

    # Authentication-Results (added by the receiving server -- the trustworthy source)
    ar = " ".join(msg.get_all("Authentication-Results") or [])
    def grab(method):
        return [(m.group(1).lower(), m.group(0)) for m in
                re.finditer(rf"\b{method}=(\w+)[^;]*", ar, re.I)]
    for r, full in grab("spf"):
        res["spf"] = {"result": r, "detail": full.strip(),
                      "domain": (re.search(r"smtp\.mailfrom=([^\s;]+)", ar) or [None, ""])[1]}
    if not res["spf"]:
        rs = msg.get("Received-SPF", "")
        m = re.match(r"\s*(\w+)", rs)
        if m: res["spf"] = {"result": m.group(1).lower(), "detail": rs.strip(), "domain": ""}
    for r, full in grab("dkim"):
        m = re.search(r"header\.d=([^\s;]+)", full) or re.search(r"header\.i=@?([^\s;]+)", full)
        d = (m.group(1) if m else "").split("@")[-1].lower()
        res["dkim"].append({"result": r, "domain": d, "detail": full.strip()})
    for r, full in grab("dmarc"):
        res["dmarc"] = {"result": r, "detail": full.strip(),
                        "policy": (re.search(r"\(p=(\w+)", full) or [None, ""])[1]}

    # DKIM-Signature headers (what the sender claimed)
    sigs = []
    for s in msg.get_all("DKIM-Signature") or []:
        t = parse_tags(re.sub(r"\s+", " ", s))
        sigs.append({"d": t.get("d", ""), "s": t.get("s", ""), "a": t.get("a", ""),
                     "h": t.get("h", ""), "c": t.get("c", "simple/simple")})
    res["dkim_signatures"] = sigs

    # Alignment (relaxed by default)
    mailfrom_dom = res["spf"].get("domain", "").split("@")[-1].lower() or res["return_path"]
    res["alignment"] = {
        "spf_aligned": aligned(mailfrom_dom, from_dom, False) and res["spf"].get("result") == "pass",
        "dkim_aligned": any(aligned(d["domain"], from_dom, False) and d["result"] == "pass"
                            for d in res["dkim"]),
    }
    al = res["alignment"]
    al["dmarc_would_pass"] = al["spf_aligned"] or al["dkim_aligned"]

    # Heuristic warnings
    if not ar: res["warnings"].append("No Authentication-Results header; results below may be unverified.")
    if not sigs: res["warnings"].append("No DKIM-Signature header present.")
    if res["spf"].get("result") == "pass" and not al["spf_aligned"]:
        res["warnings"].append("SPF passed but domain not aligned with From: (common spoofing trick).")
    for d in res["dkim"]:
        if d["result"] == "pass" and not aligned(d["domain"], from_dom, False):
            res["warnings"].append(f"DKIM passed for {d['domain']} but is not aligned with From: {from_dom}.")
    if msg.get("Reply-To") and domain_of(msg["Reply-To"]) != from_dom:
        res["warnings"].append("Reply-To domain differs from From domain.")
    if res["dmarc"].get("result") == "fail" and res["dmarc"].get("policy") in ("none", ""):
        res["warnings"].append("DMARC failed but policy is p=none (monitor only) -- message was not blocked.")
    return res

def dns_txt(name):
    try:
        import dns.resolver
        return ["".join(s.decode() for s in r.strings) for r in dns.resolver.resolve(name, "TXT")]
    except Exception as e:
        return [f"(lookup failed: {e.__class__.__name__})"]

def dns_report(res):
    d = res["from_domain"]
    out = {"SPF": [t for t in dns_txt(d) if t.startswith("v=spf1")],
           "DMARC": dns_txt(f"_dmarc.{d}")}
    for s in res["dkim_signatures"]:
        out[f"DKIM ({s['s']}._domainkey.{s['d']})"] = dns_txt(f"{s['s']}._domainkey.{s['d']}")
    return out

def verdict(r):
    return "PASS" if r["alignment"]["dmarc_would_pass"] else "FAIL"

def render_text(res, dns=None):
    L = ["=" * 56, " EMAIL AUTHENTICATION SUMMARY", "=" * 56,
         f"From domain : {res['from_domain']}",
         f"Return-Path : {res['return_path'] or '-'}", "",
         f"SPF   : {res['spf'].get('result', 'none').upper()}  (aligned: {res['alignment']['spf_aligned']})"]
    if not res["dkim"]: L.append("DKIM  : NONE")
    for d in res["dkim"]:
        L.append(f"DKIM  : {d['result'].upper()}  d={d['domain']}")
    L.append(f"DMARC : {res['dmarc'].get('result', 'none').upper()}  policy={res['dmarc'].get('policy') or '-'}")
    L += ["", f"Alignment verdict (DMARC would): {verdict(res)}"]
    if res["warnings"]:
        L += ["", "Warnings:"] + [f"  ! {w}" for w in res["warnings"]]
    if dns:
        L += ["", "Live DNS records:"]
        for k, v in dns.items():
            L.append(f"  {k}:"); L += [f"    {x}" for x in (v or ["(none found)"])]
    return "\n".join(L)

PAGE = """<!doctype html><meta charset=utf-8><title>Email Auth Analyzer</title>
<style>body{font-family:system-ui;max-width:820px;margin:2rem auto;padding:0 1rem}
textarea{width:100%;height:260px;font-family:monospace}pre{background:#111;color:#0f0;padding:1rem;overflow:auto}
button{padding:.6rem 1.2rem}</style>
<h2>SPF / DKIM / DMARC Header Analyzer</h2>
<form method=post><textarea name=raw placeholder="Paste raw email headers here (Show original / View source)"></textarea>
<label><input type=checkbox name=dns> live DNS lookup</label><br><br><button>Analyze</button></form>@@RESULT@@"""

class H(BaseHTTPRequestHandler):
    def _send(self, body):
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.end_headers()
        self.wfile.write(body.encode())
    def do_GET(self): self._send(PAGE.replace("@@RESULT@@", ""))
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        f = parse_qs(self.rfile.read(n).decode())
        raw = f.get("raw", [""])[0]
        import html
        res = analyze(raw)
        txt = render_text(res, dns_report(res) if "dns" in f else None)
        self._send(PAGE.replace("@@RESULT@@", f"<pre>{html.escape(txt)}</pre>"))

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("file", nargs="?"); ap.add_argument("--dns", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--web", action="store_true"); ap.add_argument("--port", type=int, default=8000)
    a = ap.parse_args()
    if a.web:
        print(f"Open http://127.0.0.1:{a.port}"); HTTPServer(("127.0.0.1", a.port), H).serve_forever()
    raw = open(a.file).read() if a.file else sys.stdin.read()
    res = analyze(raw)
    print(json.dumps(res, indent=2) if a.json else render_text(res, dns_report(res) if a.dns else None))
