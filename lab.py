#!/usr/bin/env python3
"""
Local SPF / DKIM / DMARC lab -- no real domain needed.
Fake domain: example.test   Fake DNS: a Python dict (what you'd normally put in DNS).
Setup:  pip install dkimpy cryptography
Run:    python lab.py
"""
import os, re, base64, subprocess, dkim
from email.message import EmailMessage
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from header_analyzer import analyze, render_text

DOMAIN, SELECTOR = "example.test", "mail"
GOOD_IP, BAD_IP = "203.0.113.5", "198.51.100.99"
OUT = "lab_output"; os.makedirs(OUT, exist_ok=True)

# ---------- 1. DKIM keys ----------
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
priv = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                         serialization.NoEncryption())
pub = base64.b64encode(key.public_key().public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
open(f"{OUT}/private.key", "wb").write(priv)

# ---------- 2. Fake DNS zone (these are your 3 records) ----------
def make_zone(dmarc_policy):
    return {
        DOMAIN: f"v=spf1 ip4:{GOOD_IP} -all",
        f"{SELECTOR}._domainkey.{DOMAIN}": f"v=DKIM1; k=rsa; p={pub}",
        f"_dmarc.{DOMAIN}": f"v=DMARC1; p={dmarc_policy}; rua=mailto:dmarc@{DOMAIN}",
        "evil.test": f"v=spf1 ip4:{BAD_IP} -all",   # attacker's own domain, own valid SPF
    }
ZONE = make_zone("none")

def dns_txt(name):
    name = name.decode() if isinstance(name, bytes) else name
    return ZONE.get(name.rstrip("."))

# ---------- 3. Receiver: does the 3 checks ----------
def check_spf(ip, mailfrom_domain):
    rec = dns_txt(mailfrom_domain)
    if not rec or not rec.startswith("v=spf1"): return "none"
    for t in rec.split()[1:]:
        if t.startswith("ip4:") and t[4:] == ip: return "pass"
    if rec.endswith("-all"): return "fail"
    return "softfail" if rec.endswith("~all") else "neutral"

def check_dkim(raw):
    if b"DKIM-Signature" not in raw: return "none", ""
    ok = dkim.verify(raw, dnsfunc=lambda n, **k: (dns_txt(n) or "").encode())
    d = re.search(rb"\bd=([^;\s]+)", raw)
    return ("pass" if ok else "fail"), (d.group(1).decode() if d else "")

def org(d): return ".".join(d.lower().split(".")[-2:])

def receive(raw, ip, mailfrom):
    from_dom = re.search(rb"(?mi)^From:.*@([\w.\-]+)", raw).group(1).decode()
    mf_dom = mailfrom.split("@")[-1]
    spf = check_spf(ip, mf_dom)
    dk, dk_dom = check_dkim(raw)
    spf_al = spf == "pass" and org(mf_dom) == org(from_dom)
    dk_al = dk == "pass" and org(dk_dom) == org(from_dom)
    rec = dns_txt(f"_dmarc.{from_dom}")
    pol = re.search(r"p=(\w+)", rec).group(1) if rec else "none"
    dm = "pass" if (spf_al or dk_al) else "fail"
    action = "DELIVERED" if dm == "pass" or pol == "none" else ("SPAM FOLDER" if pol == "quarantine" else "REJECTED")
    ar = (f"Authentication-Results: lab.receiver;\n"
          f"       dkim={dk} header.d={dk_dom or '-'};\n"
          f"       spf={spf} smtp.mailfrom={mailfrom};\n"
          f"       dmarc={dm} (p={pol.upper()}) header.from={from_dom}\n")
    return ar.encode() + b"Return-Path: <" + mailfrom.encode() + b">\n" + raw, action

# ---------- 4. Build emails ----------
def build(frm, subject="Test", body="Hello"):
    m = EmailMessage(); m["From"] = frm; m["To"] = "student@receiver.test"
    m["Subject"] = subject; m["Date"] = "Thu, 03 Dec 2026 10:00:00 +0000"
    m.set_content(body); return m.as_bytes()

def sign(raw):
    return dkim.sign(raw, SELECTOR.encode(), DOMAIN.encode(), priv,
                     include_headers=[b"from", b"to", b"subject", b"date"]) + raw

def run(title, raw, ip, mailfrom, fname):
    full, action = receive(raw, ip, mailfrom)
    open(f"{OUT}/{fname}", "wb").write(full)
    print(f"\n######## {title}\nSent from IP {ip}, envelope {mailfrom}")
    print(render_text(analyze(full.decode())))
    print(f">>> RECEIVER ACTION: {action}")

if __name__ == "__main__":
    legit = sign(build(f"alice@{DOMAIN}"))
    for pol in ("none", "reject"):
        ZONE = make_zone(pol)
        print("\n" + "=" * 60 + f"\n DMARC POLICY = {pol}\n" + "=" * 60)
        run("1. LEGIT: authorized IP + signed", legit, GOOD_IP, f"alice@{DOMAIN}", f"1_legit_{pol}.eml")
        run("2. SPOOF: attacker IP, forged From, no signature",
            build(f"ceo@{DOMAIN}", "Urgent wire transfer"), BAD_IP, f"ceo@{DOMAIN}", f"2_spoof_{pol}.eml")
        run("3. FORWARDED: signed mail via a mailing list/forwarder (SPF fails, DKIM saves it)",
            legit, "192.0.2.77", f"alice@{DOMAIN}", f"3_forwarded_{pol}.eml")
        tampered = legit.replace(b"Hello", b"Send money to me")
        run("4. TAMPERED: signature copied, body changed, sent from attacker IP",
            tampered, BAD_IP, f"ceo@{DOMAIN}", f"4_tampered_{pol}.eml")
        run("5. LOOKALIKE: attacker's own SPF passes, but From: is forged (alignment fails)",
            build(f"ceo@{DOMAIN}"), BAD_IP, "bounce@evil.test", f"5_lookalike_{pol}.eml")
