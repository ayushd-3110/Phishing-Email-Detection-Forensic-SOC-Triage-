# Lab 04: URL and Attachment Static Analysis

## Objective
Statically inspect embedded URLs, redirect patterns, and attachment metadata/hashes without clicking links or executing files.

## Steps
1. Extract URLs from each email body/HTML part using plain text or Python.
2. Defang all suspicious/malicious URLs (e.g., hxxps://example[.]com).
3. Record any attachment filenames, MIME types, and SHA-256 hashes.
4. Note obfuscation techniques (URL shorteners, mismatched display text, double extensions).

## Evidence to Save
- Save sanitized findings and screenshots in portfolio-evidence/lab-04/.
