📧 Secure Email Authentication Gateway (SPF, DKIM, DMARC)

📌 1. Introduction

Anyone can write a fake "From" address on an email, and attackers use this for spoofing and phishing 🎣. SPF, DKIM and DMARC are three DNS-based checks that let the receiving server decide whether an email is genuine.

🔐 2. Protocols
🖥️ SPF: the domain lists the IP addresses allowed to send its mail. The receiver checks the sender's IP against the list.
v=spf1 ip4:203.0.113.5 -all
✍️ DKIM: the sender signs each email with a private key. The receiver verifies it with the public key in DNS. If the email was changed on the way, the check fails.
mail._domainkey.example.test TXT "v=DKIM1; k=rsa; p=<key>"
🛡️ DMARC: SPF or DKIM must pass and match the From domain (alignment). The policy says what to do on failure: none (only report), quarantine or reject.
_dmarc.example.test TXT "v=DMARC1; p=reject"

SPF checks the server, DKIM checks the message, and DMARC links both to the From address and sets the action.

🛠️ 3. Implementation

I had no domain, so I built a local lab in Python 🐍:

🌐 A fake domain, example.test, with the 3 DNS records stored in a Python dictionary.
🔑 A real 2048-bit RSA key pair. Emails were signed and verified with dkimpy.
📬 A receiver that runs the SPF, DKIM and DMARC checks and delivers, quarantines or rejects the email.
🔁 Every test was run first with p=none (monitoring), then with p=reject (enforcement).
🔍 A header analyzer tool (command line and web page). It reads raw headers and prints the SPF, DKIM and DMARC results, the alignment result and warnings.
📊 4. Results
#	Scenario	SPF	DKIM	DMARC	p=none	p=reject
1	✅ Legit, signed	pass	pass	pass	delivered	delivered
2	🕵️ Spoofed, no signature	fail	none	fail	delivered	🚫 rejected
3	🔄 Forwarded	fail	pass	pass	delivered	delivered
4	✂️ Tampered body	fail	fail	fail	delivered	🚫 rejected
5	🎭 Attacker's own SPF, fake From	pass (not aligned)	none	fail	delivered	🚫 rejected

(📸 Add screenshots of the analyzer output here.)

Scenario 2 shows that monitor mode does not block fake emails, and reject does.
Scenario 3 shows why DMARC accepts SPF or DKIM. Forwarding breaks SPF, but the signature still passes.
Scenario 4: a changed body breaks the DKIM signature.
Scenario 5: SPF passes for the attacker's domain, but it doesn't match the From address, so DMARC fails.
⚠️ 5. Limitations

DNS is simulated and no real email was sent, but the DKIM cryptography is real. The analyzer reads the receiver's result header and does not re-verify signatures.

🏁 6. Conclusion

The three protocols work as layers 🧱. Fake emails are blocked only when DMARC is set to reject, while legitimate and forwarded emails still get through. In a real deployment, the same records go into the domain's DNS, and DMARC moves from none to quarantine to reject after checking the reports.
