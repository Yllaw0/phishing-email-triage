# Case 01: Fake ALDI Rewards

| Field | Value |
|---|---|
| Date received | 13 Oct 2026, 16:32 UTC |
| Date analyzed | Dec 2026 |
| Analyst | Rodney Johnson |
| Impersonated brand | ALDI |
| Lure type | Reward / free gift |
| **Verdict** | **Malicious** |
| **Confidence** | **High** |

## Summary

The email pretends to be an ALDI loyalty program announcing a "reward package ready to ship" and pushes the recipient to click a **CLAIM MY GIFT** button. It was sent from attacker-controlled domains through a rented hosting server, and every link points to a dedicated, recently registered phishing domain. Verdict: malicious, most likely built to harvest personal or payment information.

## Header Analysis

| Field | Value (defanged) |
|---|---|
| Subject | Your ALDI reward package is ready to ship |
| Display name | Loyalty Rewards Program |
| From | lomqezanvuri@ybtshadow[.]org |
| Reply-To | lomqezanvuri@ybtshadow[.]org |
| Return-Path | lomqezanvuri@yeah[.]barringtonandrei[.]com |
| Message-ID domain | ybtshadow[.]org |
| Originating IP | 188[.]245[.]28[.]92 |
| EHLO name | 3xt380eq405hzyTK6v[.]com |

Findings:
- The `Received` chain has two hops. The bottom (originating) hop shows the email entering Yahoo from `188[.]245[.]28[.]92`, which identified itself with a random-looking EHLO name.
- None of the domains in From, Return-Path, Reply-To, or Message-ID belong to ALDI.
- The From domain and the Return-Path domain are different attacker-controlled domains.

## Authentication

| Check | Result | What it means |
|---|---|---|
| SPF | pass | `188[.]245[.]28[.]92` is authorized to send for `barringtonandrei[.]com`, the attacker's own domain |
| DKIM (`d=`) | pass, `ybtshadow[.]org` | The message was signed by the attacker's own domain |
| DMARC | pass (p=REJECT) | The visible From domain (`ybtshadow[.]org`) aligns with the DKIM domain |

**Key finding:** all three checks pass because the attacker registered their own domains and set up authentication correctly. Passing proves the email came from the domains it claims (which the attacker controls). It does **not** prove the sender is ALDI or trustworthy.

## Infrastructure & Reputation

| Indicator | Source | Result |
|---|---|---|
| `188[.]245[.]28[.]92` | AbuseIPDB | 0 reports. Hetzner Online GmbH (AS24940), Nuremberg, Germany. Usage type: Data Center/Web Hosting. Hostname `92sw388[.]psychologycorinth[.]us[.]com` |
| `ybtshadow[.]org` | WHOIS | Created 2026-03-06 via Namecheap (~7 months before the email) |
| `barringtonandrei[.]com` | WHOIS | Created 2026-09-26 via Namecheap: **17 days old** when the email was sent |
| `cobraessential[.]com` | VirusTotal | 0/92 detections. Namecheap. Created ~4 months before analysis |
| `cobraessential[.]com` | urlscan.io (private) | Root domain resolves to `38[.]7[.]207[.]156` (AS263702, Santiago, Chile) and serves a default Apache test page. urlscan lists the domain as ~4 years old, which conflicts with VirusTotal's creation date and suggests an expired domain re-registered by the attacker |

Zero detections do not mean safe. Taken together, these results describe rented hosting, very young domains, and a dedicated link domain that hides its content behind a blank root page.

## Obfuscation & Evasion

- Product and logo images are screenshots of real ALDI content hosted on Google's Blogger image service (`blogger[.]googleusercontent[.]com`), abusing a trusted third-party host. The image file names (`Capture d'écran 2026-10-13…`, French for "Screenshot") show they were captured the same day the email was sent.
- Each link uses a different random subdomain of the same domain.

## Body & Links

| Link (defanged) | Purpose | Reputation result |
|---|---|---|
| hxxp://4fq[.]cobraessential[.]com/… | Link wrapped around the ALDI logo | Domain 0/92 on VirusTotal |
| hxxp://799[.]cobraessential[.]com/… | **"CLAIM MY GIFT"** call-to-action button | Domain 0/92 on VirusTotal |
| hxxp://dgi[.]cobraessential[.]com/… | Fake "unsubscribe" link (clicking confirms the address is active) | Domain 0/92 on VirusTotal |
| hxxp://9evganpz[.]cobraessential[.]com/… | 1×1 tracking pixel | Domain 0/92 on VirusTotal |

Tracking pixel present: **Yes**

Recurring numeric strings appear across the link paths, consistent with campaign and recipient tracking IDs.

## Attachments

None.

## Top 3 Evidence

1. **ALDI impersonation with no ALDI infrastructure.** Sent from attacker-controlled domains (`ybtshadow[.]org`, and `barringtonandrei[.]com`, registered 17 days earlier) through a rented Hetzner server with a random EHLO name. SPF/DKIM/DMARC passed only for the attacker's own domains.
2. **Dedicated malicious link infrastructure.** Every link points to `cobraessential[.]com`, a recently registered domain using a different random subdomain per link, tracking IDs, a fake unsubscribe link, and a blank default root page.
3. **Social engineering and trusted-host abuse.** A fake "reward package" with a "CLAIM MY GIFT" button (reward + urgency), built from same-day screenshots of real ALDI content hosted on Google's Blogger service.

## IOCs

| Type | Value (defanged) | Notes |
|---|---|---|
| Sender address | lomqezanvuri@ybtshadow[.]org | From / Reply-To |
| Sender address | lomqezanvuri@yeah[.]barringtonandrei[.]com | Return-Path |
| Domain | ybtshadow[.]org | Sending domain, DKIM signer |
| Domain | barringtonandrei[.]com | Return-Path domain, 17 days old |
| Domain | cobraessential[.]com | Link, unsubscribe, and tracking-pixel domain |
| Domain | 4fq[.]cobraessential[.]com, 799[.]cobraessential[.]com, dgi[.]cobraessential[.]com, 9evganpz[.]cobraessential[.]com | Per-link subdomains |
| IP address | 188[.]245[.]28[.]92 | Originating mail server (Hetzner) |
| IP address | 38[.]7[.]207[.]156 | Hosting for cobraessential[.]com at time of analysis |
| Hostname | 3xt380eq405hzyTK6v[.]com | EHLO name |

## MITRE ATT&CK

| Technique | ID |
|---|---|
| Phishing for Information: Spearphishing Link | T1598.003 |
| User Execution: Malicious Link | T1204.001 |
| Acquire Infrastructure: Domains | T1583.001 |

## Recommended Response

1. Block `cobraessential[.]com` and all its subdomains at the web proxy / DNS filter.
2. Search all mailboxes for this email (sender domains, subject, link domain) and remove every copy.
3. Review proxy and DNS logs for any user who reached `cobraessential[.]com`; for those users, reset credentials, revoke sessions, and monitor for payment fraud.
4. Block the sender domains (`ybtshadow[.]org`, `barringtonandrei[.]com`) at the email gateway, recognizing the attacker rotates domains.
5. Report the domains to the registrar (Namecheap abuse) and the sending IP to the hosting provider.
6. Use this email in user awareness training as an example of a "free reward" lure.

## Screenshots

Personal details (recipient email address and username) and private IP addresses are blurred.

**Raw headers: authentication results, Received chain, sender domains**

![Raw headers: authentication results, Received chain, sender domains](../screenshots/case01-headers.png)

**HTML body: logo link on a cobraessential subdomain**

![HTML body: logo link on a cobraessential subdomain](../screenshots/case01-links-1.png)

**HTML body: product image hosted on Google Blogger**

![HTML body: product image hosted on Google Blogger](../screenshots/case01-links-2.png)

**HTML body: CTA button, fake unsubscribe link, and 1×1 tracking pixel**

![HTML body: CTA button, fake unsubscribe link, and 1×1 tracking pixel](../screenshots/case01-links-3.png)

**VirusTotal: cobraessential.com (0/92, created ~4 months earlier)**

![VirusTotal: cobraessential.com (0/92, created ~4 months earlier)](../screenshots/case01-virustotal.png)

**urlscan.io (private): root domain serves a default Apache page**

![urlscan.io (private): root domain serves a default Apache page](../screenshots/case01-urlscan-1.png)

**urlscan.io: hosting IP and AS in Chile**

![urlscan.io: hosting IP and AS in Chile](../screenshots/case01-urlscan-2.png)

**AbuseIPDB: sending IP on Hetzner hosting**

![AbuseIPDB: sending IP on Hetzner hosting](../screenshots/case01-abuseipdb.png)

**WHOIS: ybtshadow.org creation date**

![WHOIS: ybtshadow.org creation date](../screenshots/case01-whois-ybtshadow.png)

**WHOIS: barringtonandrei.com created 17 days before the email**

![WHOIS: barringtonandrei.com created 17 days before the email](../screenshots/case01-whois-barringtonandrei.png)
