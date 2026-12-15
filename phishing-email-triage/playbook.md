# Phishing Email Triage Playbook

A repeatable, step-by-step process for analyzing a suspicious email and reaching a verdict. Every case in this repo follows these steps in order.

---

## Safety & Handling Rules

These apply to every step.

- Handle raw emails (`.eml`) **only inside the isolated analysis VM** (ANALYSIS segment behind pfSense, no shared clipboard, drag-and-drop, or shared folders).
- **Never** open a sample in a mail client on the host, click a link, or open or execute an attachment.
- Take a VM snapshot before handling a new sample; roll back if anything unexpected happens.
- **Defang** every URL, domain, and IP in notes and reports: `http` → `hxxp`, `.` → `[.]`
- **Never publish:** raw `.eml` files, attachments, live links, the recipient's personal info (email address, name, account IDs), lab IPs/MACs, or credentials.

---

## Tools

| Tool | Purpose |
|---|---|
| Text editor / raw message view | Read full headers and HTML source |
| CyberChef | Decode Base64, quoted-printable, hidden Unicode characters |
| VirusTotal | Reputation for URLs, domains, IPs, file hashes |
| urlscan.io | Safely "visit" a URL and capture what it shows |
| AbuseIPDB | Reputation and abuse reports for sending IPs |
| WHOIS lookup | Domain registration date and registrar |
| `sha256sum` | Hash attachments without opening them |

---

## Step 1: Intake

- [ ] Save the raw message as `.eml` inside the analysis VM
- [ ] Record: case ID, date received, subject, claimed sender, recipient (redact in the report)
- [ ] Note the **lure**: what brand is impersonated and what the email wants the reader to do (click, pay, log in, open a file)
- [ ] Note **pressure tactics**: urgency, rewards, threats, fake invoices or deliveries

## Step 2: Header Analysis

- [ ] Read the `Received` lines **bottom to top**. The bottom one is where the email entered the recipient's mail system
- [ ] Record the **originating IP** and the **EHLO/HELO name** the sending server used
- [ ] Compare the domains in **From**, **Return-Path**, **Reply-To**, and **Message-ID**. Do they match each other? Do any belong to the claimed brand?
- [ ] Check that the `Date` header is consistent with the `Received` timestamps
- [ ] Flag random-looking hostnames, lookalike domains, and long or nested subdomains

## Step 3: Authentication (SPF / DKIM / DMARC)

- [ ] **SPF:** is the sending IP authorized for the **Return-Path** domain?
- [ ] **DKIM:** did it pass, and **which domain signed it** (`d=`)?
- [ ] **DMARC:** does the visible **From** domain align with the domain that passed SPF or DKIM?
- [ ] Interpret the results correctly:
  - **Pass** only proves the email came from the domain it claims, which **the attacker may own**. It does **not** prove the sender is legitimate.
  - DKIM signed by a third-party provider (e.g. `gappssmtp.com` = Google) means the attacker used that provider's service.
  - **None / fail / missing** records mean nothing ties the email to a real organization.

## Step 4: Decode Obfuscation

- [ ] Find encoded headers (`=?UTF-8?B?...?=` = Base64, `=?UTF-8?Q?...?=` = quoted-printable)
- [ ] Decode them in CyberChef and record the real display name and subject
- [ ] Check for hidden characters with **Escape Unicode Characters** (e.g. `‌` zero-width non-joiner) and filler characters inserted to break up keywords
- [ ] Note the evasion technique used

## Step 5: Body Analysis

- [ ] View the HTML source (never the rendered email)
- [ ] List every link (`href`) and compare it with the text or image it's attached to
- [ ] Identify externally hosted images (e.g. `imgur.com`); an image-only email is a text-filter evasion technique
- [ ] Identify **tracking pixels** (1×1 images), which confirm to the attacker that the address is live
- [ ] Look for repeated IDs in URLs that track individual recipients
- [ ] Defang all extracted URLs

## Step 6: URL, Domain & IP Reputation

- [ ] Check each URL and domain on VirusTotal and urlscan.io (use urlscan's **unlisted/private** option)
- [ ] Check the originating IP on AbuseIPDB and VirusTotal
- [ ] Look up the domain age with WHOIS. Newly registered domains are a strong phishing signal
- [ ] Never visit a link directly, even inside the VM

## Step 7: Attachment Analysis (if present)

- [ ] Identify the file name, type, and size from the MIME headers
- [ ] Extract it inside the VM **without opening it**
- [ ] Hash it with `sha256sum` and look up the **hash** on VirusTotal (search the hash; don't upload files that could contain sensitive data)
- [ ] Note double extensions, macro-enabled Office files, archives, HTML attachments, and disk images (`.iso`, `.img`)

## Step 8: Verdict

- [ ] Classify: **Malicious** / **Suspicious** / **Spam** / **Legitimate**
- [ ] State a confidence level (High / Medium / Low)
- [ ] List the **top 3 pieces of evidence**, favoring technical evidence (authentication, infrastructure, obfuscation) over easily fixed details like typos

## Step 9: Indicators of Compromise (IOCs)

Record all IOCs in a defanged table:

| Type | Value (defanged) | Notes |
|---|---|---|
| Sender address | | |
| Domain | | |
| IP address | | |
| URL | | |
| File hash (SHA256) | | |

## Step 10: MITRE ATT&CK Mapping

| Technique | ID | Applies when |
|---|---|---|
| Phishing: Spearphishing Attachment | T1566.001 | A malicious file is attached |
| Phishing: Spearphishing Link | T1566.002 | A malicious link is the delivery method |
| Phishing for Information: Spearphishing Link | T1598.003 | The goal is to harvest credentials or personal data |
| User Execution | T1204 | The attack depends on the user clicking or opening something |

## Step 11: Response Recommendations

- [ ] Block the sender addresses and domains at the email gateway
- [ ] Block the malicious URLs and domains at the web proxy / DNS filter
- [ ] Search all mailboxes for the same email (sender, subject, URLs) and remove copies
- [ ] Check proxy and DNS logs for anyone who clicked
- [ ] If anyone clicked or entered credentials: reset passwords, revoke sessions, and check for MFA changes and suspicious sign-ins
- [ ] Report the phishing to the impersonated brand and to the hosting/abuse contacts
- [ ] Share the lure with users as an awareness example

## Step 12: Document

- [ ] Fill out the case report template (`case-template.md`)
- [ ] Redact personal info and lab details from screenshots
- [ ] Defang every indicator
