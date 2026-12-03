# Local Lab (no domain needed)

## Run it (3 commands)
```
pip install dkimpy cryptography
python lab.py
python lab.py > lab_results.txt     # save output for your report
```
Keep `header_analyzer.py` in the same folder. Emails are saved in `lab_output/`.

## What it does
- Fake domain `example.test`. The "DNS" is a Python dict in `lab.py` (`make_zone`). Those 3 lines ARE your SPF, DKIM, DMARC records.
- Makes a real RSA key, really signs emails, really verifies the signature.
- Runs 5 scenarios, first with DMARC `p=none` (monitor), then `p=reject` (enforce).

| # | Scenario | SPF | DKIM | DMARC | p=none | p=reject |
|---|----------|-----|------|-------|--------|----------|
| 1 | Legit mail | pass | pass | pass | delivered | delivered |
| 2 | Spoofed, no signature | fail | none | fail | delivered | REJECTED |
| 3 | Forwarded (SPF breaks) | fail | pass | pass | delivered | delivered |
| 4 | Tampered body | fail | fail | fail | delivered | REJECTED |
| 5 | Attacker's own SPF, fake From | pass (not aligned) | none | fail | delivered | REJECTED |

## Web tool
`python header_analyzer.py --web` → open http://127.0.0.1:8000 → paste any file from `lab_output/`.

## For your report
Screenshots: the table above, the web tool output for scenario 2, and the p=none vs p=reject difference.
Say clearly: "Local lab, simulated DNS, real DKIM crypto." Honesty = good marks.
