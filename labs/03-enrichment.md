# 03 · Enrich indicators and write a verdict

| Source | Look up | Record |
| --- | --- | --- |
| [VirusTotal](https://www.virustotal.com/) | Search existing reports by SHA-256 or permitted domain | Engines, report date, detection names and confidence |
| [AbuseIPDB](https://www.abuseipdb.com/) | Check a public source IP from a trusted Received hop | Abuse score, last report date, ASN/ISP context |
| [URLscan.io](https://urlscan.io/) | Search existing reports by domain | Scan date, final hostname, redirects and page context |

1. Separate case evidence from shareable indicators. Keep confidential URLs, tokens, private IPs, personal information and raw files within approved tooling. Use reputation searches against existing reports. For authorized private analysis, document the approved tooling and submission visibility. URLscan unlisted scans are accessible to vetted third parties.
2. Timestamp each lookup in UTC. Record unsupported, stale and no-result lookups explicitly. A clean or empty reputation result is weak evidence. Shared mail relays and CDNs can carry benign and malicious traffic.
3. Choose **malicious**, **suspicious**, **benign** or **inconclusive** and state confidence and why. Combine authentication and message/content clues, user exposure and enrichment.
4. Document what L1 proposes and what L2 must verify. For synthetic reserved domains and documentation IPs, write `training placeholder — external lookup skipped`.

[URLscan visibility](https://docs.urlscan.io/pages/visibility) · [AbuseIPDB documentation](https://docs.abuseipdb.com/) · [VirusTotal private scanning](https://docs.virustotal.com/reference/private-files)
