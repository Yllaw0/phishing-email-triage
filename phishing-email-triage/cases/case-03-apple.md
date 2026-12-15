# Case 03: Fake Apple App Store Receipt

| Field | Value |
|---|---|
| Date received | 5 Apr 2020, 22:17 UTC |
| Date analyzed | Dec 2026 |
| Analyst | Rodney Johnson |
| Impersonated brand | Apple |
| Lure type | Fake purchase receipt / invoice |
| **Verdict** | **Malicious** |
| **Confidence** | **High** |

## Summary

The email is a fake Apple App Store receipt claiming the recipient's Apple ID was used to buy the dating app "Bumble – Meet New People," and tells them to open "the document attached" to cancel the purchase. It was sent through a Google account from a randomly generated domain, hides the "Apple Store" sender name with invisible characters, and delivers the entire message as a single embedded image. Verdict: malicious.

## Header Analysis

| Field | Value (defanged) |
|---|---|
| Subject (decoded) | Fw: [Action Required] (Receipt Invoice) Thank you for your recent purchase [U+200E][U+200E]Bumble - Meet New People on Sun, Apr 5, 2020 [CS#NFQ45884015_F65498851251018] |
| To | bumble@app[.]confirmation[.]com (fake) |
| Bcc | Recipient (redacted) |
| Display name (decoded) | Apple Store (with hidden zero-width characters) |
| From | donotreplys[.]takanome-no_mihawk21885@sekai-ichino[.]zangeki895620018[.]aseloleaweuwadaw[.]com |
| Return-Path | Same as From |
| Message-ID domain | mail[.]gmail[.]com |
| Originating IP | 209[.]85[.]167[.]194 (Google mail server) |
| EHLO name | mail-oi1-f194[.]google[.]com |

Findings:
- The email was relayed through **Google's mail servers**: it was sent from a Gmail/Google Workspace account, not from Apple.
- The sender domain is a long chain of random-looking subdomains on a randomly generated base domain. The local part `donotreplys` imitates a legitimate "donotreply" address.
- The `X-Attachment-Id` format (`ii_…`) is Gmail's, independently confirming the Gmail sending account.
- **The real recipient was in `Bcc`**, while the `To` field holds a fake address (`bumble@app[.]confirmation[.]com`). Hiding the victim list in Bcc is a mass-mailing technique: each recipient can't see who else received it, and the `To` line looks like an official confirmation address.
- The subject is dressed up as a **forwarded** message (`Fw:`) with a fake case number (`[CS#NFQ45884015_F65498851251018]`) and a specific purchase date to look like a genuine Apple support ticket.

## Authentication

| Check | Result | What it means |
|---|---|---|
| SPF | **none** | The sender domain publishes no SPF record |
| DKIM (`d=`) | pass, `sekai-ichino-zangeki895620018-aseloleaweuwadaw-com[.]20150623[.]gappssmtp[.]com` | Signed by **Google** on behalf of the account (`gappssmtp[.]com`), not by any domain the sender owns |
| DMARC | **none** | No DMARC record, so nothing ties the From domain to a real organization |

**Key finding:** unlike Cases 01 and 02, this attacker didn't set up their own authentication. They borrowed Google's sending reputation instead.

## Obfuscation & Evasion

- **Hidden characters in the sender name:** the display name is Base64-encoded across three chunks. Decoding it in CyberChef and applying *Escape Unicode Characters* revealed **zero-width non-joiner characters (U+200C)** between every letter of "Apple Store." To a person it reads "Apple Store"; to a filter looking for that exact text, it doesn't match.
- **Image-only body:** the text/plain part contains only `[image: image.png]`, and the HTML part contains only an inline image (`cid:` reference). The entire message is a picture, so text filters have nothing to scan.
- **Encoded subject with more hidden characters:** the subject is quoted-printable (`=?UTF-8?Q?…?=`). The sequence `=E2=80=8E` appears twice before "Bumble". That decodes to **U+200E (left-to-right mark)**, another invisible character, used the same way as the zero-width characters in the sender name.

## Body & Links

The message body is a single inline PNG (`image/png`, `Content-Disposition: inline`), extracted and viewed safely in CyberChef (From Base64 → Render Image) without saving it to disk.

**Image content:** a fake Apple receipt stating the recipient's Apple ID was used to purchase "Bumble – Meet New People," that an unauthorized person may have accessed the account, and instructing the recipient to "find the document attached to cancel your purchase without delay."

**Social engineering:** fear (account compromise), embarrassment (a dating-app purchase makes the victim less likely to ask anyone for advice), and urgency ("without delay").

| Link | Purpose | Reputation result |
|---|---|---|
| None | — | — |

Tracking pixel present: No

## Attachments

**The email references an attachment that is not present.** The top-level `Content-Type` is `multipart/mixed`, the type normally used when a message carries attachments, yet MIME analysis found only three parts: the plain-text version, the HTML version, and the inline lure image. It is unknown whether a malicious attachment was removed in transit by the mail provider or was never included; the lure may also have been intended to prompt a reply.

## Infrastructure & Reputation

| Indicator | Source | Result |
|---|---|---|
| `aseloleaweuwadaw[.]com` | VirusTotal | 0/92, all vendors **"Unrated"** (no data, not "clean"). Tagged **`dga`** (algorithmically generated domain name). Registrar Wix.com, created ~2020 |
| `aseloleaweuwadaw[.]com` | WHOIS | **No match**: the domain has expired and been dropped. Disposable infrastructure |
| `209[.]85[.]167[.]194` | AbuseIPDB | Google LLC (`mail-oi1-f194[.]google[.]com`), 149 abuse reports, but whitelisted as Google infrastructure. **Not a useful IOC**: blocking it would block legitimate Gmail |

## Top 3 Evidence

1. **Apple impersonation with no Apple infrastructure.** Sent through a Google account from a randomly generated domain (flagged as DGA), with SPF none and DMARC none, so nothing ties it to Apple.
2. **Deliberate filter evasion.** Invisible Unicode characters hidden inside the "Apple Store" display name (U+200C) and the subject (U+200E), an image-only body with no text for filters to read, and the real recipient hidden in Bcc behind a fake To address.
3. **Social engineering lure.** A fake dating-app purchase exploiting fear and embarrassment, with urgency pushing the victim to open an "attached document."

## IOCs

| Type | Value (defanged) | Notes |
|---|---|---|
| Sender address | donotreplys[.]takanome-no_mihawk21885@sekai-ichino[.]zangeki895620018[.]aseloleaweuwadaw[.]com | From / Return-Path |
| Domain | aseloleaweuwadaw[.]com | Sender base domain (DGA-style, now expired) |
| Display name pattern | "Apple Store" containing U+200C zero-width characters | Useful for detection rules |
| Recipient address | bumble@app[.]confirmation[.]com | Fake To address used as a decoy |
| Subject pattern | "Receipt Invoice" + "Bumble - Meet New People" with U+200E characters, case number CS#NFQ45884015_F65498851251018 | Useful for mailbox searches |
| IP address | 209[.]85[.]167[.]194 | Google mail server. **Do not block**; context only |

## MITRE ATT&CK

| Technique | ID |
|---|---|
| Phishing: Spearphishing Attachment (intended delivery) | T1566.001 |
| User Execution: Malicious File | T1204.002 |
| Establish Accounts: Email Accounts | T1585.002 |

## Recommended Response

1. Search all mailboxes for this email (sender domain, subject keywords and case number, fake To address) and remove every copy. Because recipients were in Bcc, the search must not rely on the To field.
2. Check whether any recipient replied to the sender or opened an attachment in other copies of the campaign; isolate the device and reset credentials if so.
3. Block the sender domain at the email gateway.
4. Add a detection rule for display names containing zero-width characters, and for brand names in display names sent from unrelated domains.
5. Report the sending Gmail account to Google's abuse team.
6. Use this email in awareness training: Apple never asks you to open an attachment to cancel a purchase.

## Screenshots

Personal details (recipient email address and username) and private IP addresses are blurred.

**Raw headers: SPF none, DMARC none, Google relay**

![Raw headers: SPF none, DMARC none, Google relay](../screenshots/case03-headers-1.png)

**Raw headers: Google DKIM signature and encoded From name**

![Raw headers: Google DKIM signature and encoded From name](../screenshots/case03-headers-2.png)

**Raw headers: encoded subject, fake To, recipient in Bcc, MIME structure**

![Raw headers: encoded subject, fake To, recipient in Bcc, MIME structure](../screenshots/case03-headers-3.png)

**CyberChef: hidden U+200C characters inside "Apple Store"**

![CyberChef: hidden U+200C characters inside "Apple Store"](../screenshots/case03-displayname-decode.png)

**MIME parts: inline image, no attachment**

![MIME parts: inline image, no attachment](../screenshots/case03-mime.png)

**The lure image rendered safely in CyberChef**

![The lure image rendered safely in CyberChef](../screenshots/case03-rendered-image.png)

**VirusTotal: sender domain "Unrated", tagged dga**

![VirusTotal: sender domain "Unrated", tagged dga](../screenshots/case03-virustotal.png)

**AbuseIPDB: Google mail server, whitelisted**

![AbuseIPDB: Google mail server, whitelisted](../screenshots/case03-abuseipdb.png)

**WHOIS: domain no longer exists**

![WHOIS: domain no longer exists](../screenshots/case03-whois.png)
