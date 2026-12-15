# Case 02: Fake FedEx Parcel Notice

| Field | Value |
|---|---|
| Date received | 15 Jul 2025, 14:40 UTC |
| Date analyzed | Dec 2026 |
| Analyst | Rodney Johnson |
| Impersonated brand | FedEx |
| Lure type | Package delivery |
| **Verdict** | **Malicious** |
| **Confidence** | **High** |

## Summary

The email claims a parcel is "waiting for delivery" and consists almost entirely of two clickable images hosted on imgur, linking to a phishing domain registered 29 days before the email was sent. It was sent from two attacker-controlled domains through a rented hosting server, with the recipient's own username placed in the sender name to make it look personal. Verdict: malicious.

## Header Analysis

| Field | Value (defanged) |
|---|---|
| Subject (decoded) | Your Parcel number #25987463145 is waiting for delivery |
| Display name | "[recipient username — redacted], FedEx" |
| From | adamschultz@njlriver[.]org |
| Reply-To | adamschultz@njlriver[.]org |
| Return-Path | adamschultz@cup[.]nurgrand[.]com |
| Message-ID domain | cup[.]nurgrand[.]com |
| Originating IP | 185[.]175[.]58[.]233 |
| EHLO name | NudgeWorry[.]com |

Findings:
- The attacker uses **two separate domains**: `njlriver[.]org` for the visible From and Reply-To, and `nurgrand[.]com` for the Return-Path and Message-ID. Neither belongs to FedEx.
- The EHLO name is unrelated to FedEx or either sending domain.
- The recipient's Yahoo username was automatically inserted in front of "FedEx" in the display name, making a mass campaign look personal.

## Authentication

| Check | Result | What it means |
|---|---|---|
| SPF | pass | `185[.]175[.]58[.]233` is authorized for `cup[.]nurgrand[.]com`, the attacker's own domain |
| DKIM (`d=`) | pass, `njlriver[.]org` | Signed by the attacker's own domain |
| DMARC | pass (p=REJECT) | The visible From domain aligns with the DKIM domain |

**Key finding:** the same tactic as Case 01. The attacker registered their own domains and configured authentication, so every check passes. Passing proves control of those domains, not legitimacy.

## Obfuscation & Evasion

- **Encoded subject:** the subject is Base64-encoded (`=?UTF-8?B?…?=`) with **filler dashes inserted between every character** to break up keywords for filters. Decoded in CyberChef using From Base64 with "Remove non-alphabet chars."
- **Image-only body:** the visible message is two images hosted on `i[.]imgur[.]com`, with almost no text for filters to read. This abuses a trusted third-party host: blocking imgur entirely would cause widespread false positives, so only the specific image URLs should be reported.
- **Social engineering:** urgency ("waiting for delivery") and familiarity (a specific-looking tracking number and the recipient's own username).

## Body & Links

| Link (defanged) | Purpose | Reputation result |
|---|---|---|
| hxxp://be[.]ueqshell[.]co[.]uk/3460593pj17186804Uh94833442qB2745zY1isr224514ab | Link wrapped around image 1 | urlscan.io: domain no longer resolves (DNS error) |
| hxxp://be[.]ueqshell[.]co[.]uk/3460593Ep17186804EV94833442Lc2745jE1Twu224514gQ | Link wrapped around image 2 | Domain 0 detections on VirusTotal |
| be[.]ueqshell[.]co[.]uk/3460593jl17186804TY94833442zx2745Rk1lXo224514vi | 1×1 tracking pixel | — |
| hxxps://i[.]imgur[.]com/JtBDTh4[.]png | Lure image 1 | Trusted host, abused |
| hxxps://i[.]imgur[.]com/cp49MfS[.]png | Lure image 2 | Trusted host, abused |

Tracking pixel present: **Yes**

**Correlation:** the IDs `94833442` and `224514` appear in every `ueqshell[.]co[.]uk` URL **and** in the email headers (`Message-ID: …_94833442@cup[.]nurgrand[.]com`, `List-Unsubscribe: …unsubscribe-224514`). This ties the sending domains and the link domain together as one campaign operated by one actor.

## Infrastructure & Reputation

| Indicator | Source | Result |
|---|---|---|
| `185[.]175[.]58[.]233` | AbuseIPDB | 0 reports. HostHatch LLC (AS63473), Vienna, Austria. Usage type: Data Center/Web Hosting |
| `be[.]ueqshell[.]co[.]uk` | VirusTotal | 0 detections |
| `be[.]ueqshell[.]co[.]uk` | urlscan.io (private) | HTTP 400: domain could not be resolved. **Infrastructure inactive at time of analysis** |
| `ueqshell[.]co[.]uk` | WHOIS | Registered **16 Jun 2025** via Namecheap, **29 days** before the email. The registry (Nominet) could not validate the registrant's name/address |

## Attachments

None.

## Top 3 Evidence

1. **FedEx impersonation with no FedEx infrastructure.** Sent from attacker-controlled domains (`njlriver[.]org`, `nurgrand[.]com`) through a rented HostHatch server in Austria. SPF/DKIM/DMARC passed only for the attacker's own domains.
2. **Newly registered link domain.** `ueqshell[.]co[.]uk` was 29 days old with an unverified registrant, shares campaign IDs with the sending domains, and was offline by the time of analysis.
3. **Deliberate evasion and tracking.** An image-only body on imgur to bypass text filters, a 1×1 tracking pixel, a Base64 subject padded with filler dashes, and the recipient's username in the display name.

## IOCs

| Type | Value (defanged) | Notes |
|---|---|---|
| Sender address | adamschultz@njlriver[.]org | From / Reply-To |
| Sender address | adamschultz@cup[.]nurgrand[.]com | Return-Path |
| Domain | njlriver[.]org | Sending domain, DKIM signer |
| Domain | nurgrand[.]com | Return-Path / Message-ID domain |
| Domain | ueqshell[.]co[.]uk | Link and tracking-pixel domain |
| URL | hxxp://be[.]ueqshell[.]co[.]uk/3460593pj17186804Uh94833442qB2745zY1isr224514ab | Phishing link |
| URL | hxxp://be[.]ueqshell[.]co[.]uk/3460593Ep17186804EV94833442Lc2745jE1Twu224514gQ | Phishing link |
| URL | hxxps://i[.]imgur[.]com/JtBDTh4[.]png | Lure image (report, don't block domain) |
| URL | hxxps://i[.]imgur[.]com/cp49MfS[.]png | Lure image (report, don't block domain) |
| IP address | 185[.]175[.]58[.]233 | Originating mail server (HostHatch) |
| Hostname | NudgeWorry[.]com | EHLO name |

## MITRE ATT&CK

| Technique | ID |
|---|---|
| Phishing: Spearphishing Link | T1566.002 |
| User Execution: Malicious Link | T1204.001 |
| Acquire Infrastructure: Domains | T1583.001 |

## Recommended Response

1. Block `ueqshell[.]co[.]uk` at the web proxy / DNS filter.
2. Search all mailboxes for this email (sender domains, decoded subject, link domain) and remove every copy.
3. Review proxy and DNS logs for any user who reached `ueqshell[.]co[.]uk`; for those users, reset credentials, revoke sessions, and check for payment fraud (parcel lures often ask for a "redelivery fee").
4. Block the sender domains (`njlriver[.]org`, `nurgrand[.]com`) at the email gateway.
5. Report the two imgur image URLs to imgur, and the domains to Namecheap abuse.
6. Use this email in awareness training as an example of a delivery lure.

## Screenshots

Personal details (recipient email address and username) and private IP addresses are blurred.

**Raw headers: two attacker domains, authentication results**

![Raw headers: two attacker domains, authentication results](../screenshots/case02-headers.png)

**CyberChef: first subject chunk with filler dashes removed**

![CyberChef: first subject chunk with filler dashes removed](../screenshots/case02-subject-decode-1.png)

**CyberChef: second subject chunk**

![CyberChef: second subject chunk](../screenshots/case02-subject-decode-2.png)

**HTML body: imgur images, ueqshell links, tracking pixel**

![HTML body: imgur images, ueqshell links, tracking pixel](../screenshots/case02-html.png)

**urlscan.io: link domain no longer resolves**

![urlscan.io: link domain no longer resolves](../screenshots/case02-urlscan.png)

**AbuseIPDB: sending IP on HostHatch hosting in Austria**

![AbuseIPDB: sending IP on HostHatch hosting in Austria](../screenshots/case02-abuseipdb.png)

**WHOIS: ueqshell.co.uk registered 29 days before the email**

![WHOIS: ueqshell.co.uk registered 29 days before the email](../screenshots/case02-whois.png)
