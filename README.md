# Phishing Email Triage Lab

Hands-on SOC-style triage of three real-world phishing emails, analyzed inside an isolated, firewalled analysis environment I built on my home lab. Each email was taken from header analysis through authentication review, decoding, link and infrastructure investigation, verdict, IOC extraction, MITRE ATT&CK mapping, and response recommendations, following a repeatable playbook.

## Results at a Glance

| Case | Impersonated brand | Lure | Key techniques found | Verdict |
|---|---|---|---|---|
| [01](cases/case-01-aldi.md) | ALDI | Free reward package | Attacker-owned domains passing SPF/DKIM/DMARC, 17-day-old domain, per-link random subdomains, fake unsubscribe, tracking pixel | Malicious (High) |
| [02](cases/case-02-fedex.md) | FedEx | Parcel waiting for delivery | 29-day-old link domain, image-only body on imgur, dash-padded Base64 subject, campaign IDs linking sender and link domains | Malicious (High) |
| [03](cases/case-03-apple.md) | Apple | Fake App Store receipt | Zero-width characters hidden in "Apple Store" sender name, image-only inline body, sent via Gmail, DGA-style domain | Malicious (High) |

## Skills Demonstrated

- Email header analysis (Received chain, originating IP, EHLO, From / Return-Path / Reply-To / Message-ID comparison)
- Interpreting SPF, DKIM, and DMARC, including why "pass" does not mean legitimate
- Decoding obfuscation: Base64 and quoted-printable encoded headers, hidden Unicode characters, MIME structure
- Safe extraction of embedded content without opening files
- Threat intelligence lookups: VirusTotal, urlscan.io, AbuseIPDB, WHOIS
- Correlating indicators across headers and links to tie infrastructure to a single campaign
- Building verdicts from multiple weak signals rather than a single tool result
- IOC extraction and defanging, MITRE ATT&CK mapping, incident response recommendations
- Network segmentation, firewall rule design, and control testing in pfSense

## Analysis Environment

All samples were handled only inside a dedicated analysis VM, on its own firewalled network segment.

```
Ubuntu analysis VM ── VirtualBox Internal Network "analysis-net" ── pfSense (ANALYSIS interface, em2) ── Internet
                                                                          ✖ blocked: home LAN, all lab VLANs, host PC
```

- **Hypervisor:** VirtualBox on Windows
- **Firewall:** pfSense with a dedicated **ANALYSIS** interface (`192.168.50.0/24`, DHCP pool `.100–.199`)
- **Analysis VM:** Ubuntu Desktop 26.04.1 LTS (ISO verified against the published SHA256 checksum with PowerShell `Get-FileHash`)
- **Why an Internal Network:** the existing lab VLANs run over a VirtualBox Host-only adapter, which the Windows host is also attached to. An Internal Network is visible only to VMs, so the analysis VM has no direct path to the host.
- **Host bridges disabled:** shared clipboard, drag-and-drop, and shared folders are all off, because they bypass network controls entirely (defense in depth).
- **Snapshots:** `clean-install` and `samples-loaded`, so the VM can be rolled back at any time.

### Firewall Rules (ANALYSIS interface)

Rules are evaluated top to bottom; first match wins. Anything not allowed is denied by default.

| # | Action | Protocol | Source | Destination | Port | Purpose |
|---|---|---|---|---|---|---|
| 1 | Pass | TCP/UDP | ANALYSIS subnets | ANALYSIS address (pfSense) | 53 | Allow DNS to pfSense only |
| 2 | Block (logged) | Any | ANALYSIS subnets | RFC1918 alias (10/8, 172.16/12, 192.168/16) | Any | Block all private networks |
| 3 | Pass | Any | ANALYSIS subnets | Any | Any | Allow internet for lookups |

The order is most specific to most general: the narrow DNS exception sits above the private-network block (pfSense's own address is inside 192.168.0.0/16), and the catch-all internet rule sits last so it can't override the block.

### Control Testing

| Test (from analysis VM) | Expected | Actual |
|---|---|---|
| Receive DHCP address | 192.168.50.1xx | ✅ 192.168.50.100, gateway 192.168.50.1 |
| Ping 8.8.8.8 | Allowed (Rule 3) | ✅ 0% loss |
| Ping google.com | DNS resolves (Rule 1) + allowed (Rule 3) | ✅ 0% loss |
| Ping pfSense LAN (192.168.1.1) | Blocked (Rule 2) | ✅ 100% loss, logged |
| Ping home router | Blocked (Rule 2) | ✅ 100% loss, logged |
| Ping own gateway (192.168.50.1) | Blocked: ICMP is not DNS (Rule 2) | ✅ 100% loss, logged |

Every block appeared in the pfSense firewall log under the rule description, confirming the segment can reach the internet but nothing internal, including the pfSense admin interface (least privilege).

## Lab Screenshots

Private IP addresses, MAC addresses, and device identifiers are blurred.

**Ubuntu ISO verified against the published SHA256 with PowerShell Get-FileHash**

![Ubuntu ISO verified against the published SHA256 with PowerShell Get-FileHash](screenshots/lab-01-iso-hash.png)

**pfSense console: existing LAN and VLAN interfaces**

![pfSense console: existing LAN and VLAN interfaces](screenshots/lab-02-pfsense-console.png)

**Snapshot taken before changing pfSense**

![Snapshot taken before changing pfSense](screenshots/lab-03-snapshot.png)

**New pfSense adapter on the VirtualBox Internal Network "analysis-net"**

![New pfSense adapter on the VirtualBox Internal Network "analysis-net"](screenshots/lab-04-adapter3-internal-network.png)

**ANALYSIS assigned to em2**

![ANALYSIS assigned to em2](screenshots/lab-05-interface-assignments.png)

**ANALYSIS interface configuration**

![ANALYSIS interface configuration](screenshots/lab-06-analysis-interface.png)

**DHCP server on the ANALYSIS segment**

![DHCP server on the ANALYSIS segment](screenshots/lab-07-dhcp.png)

**RFC1918 alias used by the block rule**

![RFC1918 alias used by the block rule](screenshots/lab-08-rfc1918-alias.png)

**ANALYSIS firewall rules: DNS allow, private block (logged), internet allow**

![ANALYSIS firewall rules: DNS allow, private block (logged), internet allow](screenshots/lab-09-firewall-rules.png)

**Ubuntu installer receiving a wired connection through pfSense**

![Ubuntu installer receiving a wired connection through pfSense](screenshots/lab-10-ubuntu-wired-connection.png)

**Control tests: DHCP lease, gateway, internet and DNS allowed**

![Control tests: DHCP lease, gateway, internet and DNS allowed](screenshots/lab-11-tests-1.png)

**Control tests: LAN, home router, and gateway blocked**

![Control tests: LAN, home router, and gateway blocked](screenshots/lab-12-tests-2.png)

**pfSense log: every blocked attempt matched the block rule**

![pfSense log: every blocked attempt matched the block rule](screenshots/lab-13-firewall-log.png)

**Samples stored only inside the analysis VM**

![Samples stored only inside the analysis VM](screenshots/lab-14-samples-in-vm.png)

## Methodology

Each case follows the [Triage Playbook](playbook.md):

1. Intake → 2. Header analysis → 3. Authentication → 4. Decode obfuscation → 5. Body analysis → 6. URL/domain/IP reputation → 7. Attachment analysis → 8. Verdict → 9. IOCs → 10. MITRE ATT&CK → 11. Response → 12. Documentation

Reports use the [case template](case-template.md).

## Key Takeaways

- **SPF/DKIM/DMARC "pass" only proves who controls the sending domain.** Two of the three attackers registered their own domains and configured authentication correctly.
- **Zero detections is not the same as safe.** Every phishing domain scored 0 on VirusTotal and AbuseIPDB; the verdicts came from combining weak signals: domain age, hosting type, mismatched infrastructure, and evasion techniques.
- **Domain age is one of the strongest signals.** Link and sending domains were 17 and 29 days old when used.
- **Attackers abuse trusted services** (imgur, Google Blogger, Gmail) because defenders can't block them outright. Report the specific content instead.
- **Phishing infrastructure is disposable.** By the time of analysis, one link domain no longer resolved and one sending domain had expired entirely.
- **Correlation connects the pieces.** Matching IDs in the Message-ID, unsubscribe header, and link URLs proved the FedEx sending and link domains belonged to one campaign.

## Handling & Safety (OPSEC)

- Raw `.eml` files were analyzed read-only inside the analysis VM and **are not published** in this repo.
- All URLs, domains, and IPs are **defanged** (`hxxp`, `[.]`).
- The recipient's email address, username, and lab-identifying details are redacted from all screenshots.
- Embedded content was decoded in CyberChef rather than opened, and no link was ever visited directly; URLs were checked through scanning services (urlscan.io in private mode).
- Personal account logins inside the analysis VM were done only in a private browser window and logged out afterward.

## Lessons Learned (Lab Build)

- **Snapshots before changes:** took a pfSense snapshot before resetting the admin password and before adding a new network adapter.
- **Use built-in recovery paths:** a forgotten pfSense web password was reset through the console menu's built-in option rather than unsupported workarounds.
- **Shut down cleanly:** VMs are halted through the guest OS or ACPI, never powered off mid-operation, after an earlier forced shutdown corrupted the VirtualBox VM registry.
- **Troubleshooting a VM graphics driver warning** (`vmwgfx` unsupported hypervisor) during the Ubuntu install.
- **Check before creating:** an identical firewall alias already existed. Duplicate firewall objects create clutter in real environments.
- **Validate inputs:** a single missing Base64 character silently truncated a decoded subject line, and including a MIME boundary line broke an image decode.

## Tools

pfSense · VirtualBox · Ubuntu · CyberChef · VirusTotal · urlscan.io · AbuseIPDB · WHOIS · PowerShell

## Repo Structure

```
├── README.md
├── playbook.md
├── case-template.md
├── cases/
│   ├── case-01-aldi.md
│   ├── case-02-fedex.md
│   └── case-03-apple.md
└── screenshots/
```
