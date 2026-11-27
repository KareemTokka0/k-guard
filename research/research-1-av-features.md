# Research 1: Windows security suites 2025-2026, the premium feature catalogue, and what an in-house zero-cost tool can rebuild

Research date: 27 Nov 2026.

- Facts carry source URLs.
- Rankings and "build / approximate / impossible" verdicts are my engineering judgement built on those sources, and are marked as such.
- Scope, as updated by the user: an in-house tool for him, colleagues and friends. It should rebuild every premium-tier feature of the top suites at zero cost, on top of Microsoft Defender.

---

## 1. What the independent labs say actually matters

**AV-Comparatives Consumer Summary 2025** (19 Windows products):
- Top-Rated: Avast, AVG, Bitdefender, ESET, G Data, Kaspersky, Norton.
- Real-World Protection: Gold Norton, Silver Bitdefender, Bronze Avira, Kaspersky and McAfee.
- Malware Protection Gold: Kaspersky. Advanced Threat Protection (ATP) Gold: Bitdefender and ESET (15/15). Performance Gold: Avast and AVG.
- Microsoft Defender was "Approved" with no Top-Rated or per-test medal.
- https://www.av-comparatives.org/tests/summary-report-2025/

**Real-World Protection, Jul-Oct 2025** (428 live cases, Windows 11):

| Product | Protection rate | False positives | Note |
|---|---|---|---|
| Avast, AVG, Norton | 100% | – | |
| ESET, Kaspersky | 99.5% | – | |
| Bitdefender | 99.1% | – | |
| Microsoft Defender | 99.1% | 3 | |
| Malwarebytes | 98.1% | 42 | Downgraded to "Tested" for false alarms |

- Cases are mostly drive-by exploits and direct malware links.
- A product can block at the URL, download, file-write, file-access or execution stage.
- https://www.av-comparatives.org/tests/real-world-protection-test-july-october-2025/
- **Implication:** the top products differ by 0-4 misses out of 428. False positives cost awards as often as misses do. URL and download blocking stops most real-world threats.

**ATP 2025** (15 targeted attacks ending in a C2 session):
- Techniques used: fileless PowerShell staging, obfuscated JS/VBS/HTA/LNK, LOLBins (certutil, rundll32), renamed system tools, ETW patching, user-mode unhooking, and CPL/SCR/CHM/DLL payloads.
- Microsoft opted out.
- https://www.av-comparatives.org/tests/advanced-threat-protection-test-2025-consumer/

**Defender's two measurable gaps:**
1. Offline detection was 89.2%, against 98.6% for several rivals (Malware Protection Test, March 2026).
2. Phishing coverage outside Edge and Outlook is weak.
- https://av-comparatives.org/is-microsoft-defender-enough/
- Defender's Malware Protection award in Sept 2025 was STANDARD: https://av-comparatives.org/av-comparatives-awards-2025-for-microsoft/

**AV-TEST:**
- "Top Product" means at least 17.5 of 18 points. Defender, Avast, AVG, Avira, Bitdefender, Kaspersky, McAfee and Norton were regular Top Products on Windows 11 in 2025.
- Best Protection 2025: Bitdefender Total Security.
- https://av-test.org/en/news/av-test-awards-2025-celebrating-the-very-best-of-it-security-products/ and https://www.av-test.org/en/antivirus/home-windows/windows-11/october-2025/

**SE Labs Q3 2025 (home):**
- 100% Total Accuracy: Kaspersky, McAfee, Norton.
- AAA: Microsoft, Sophos, Avast, Webroot and others.
- https://selabs.uk/news/se-labs-q3-report-reveals-rise-in-home-anti-malware-products-missing-easy-threats/

**Kaspersky in the US:** sales and updates were barred from 29 Sep 2024. https://www.bis.gov/press-release/commerce-department-prohibits-russian-kaspersky-software-u.s.-customers

---

## 2. Per-product protection layers

**Bitdefender Total Security** (https://www.bitdefender.com/en-us/consumer/total-security)
- Real-time scanning and Advanced Threat Defense (behaviour blocking).
- Multi-layer ransomware protection, Safe Files (protected folders) and Ransomware Remediation, which restores encrypted files: https://www.bitdefender.com/consumer/support/answer/13349/
  - The business version keeps tamper-proof local copies triggered by file-entropy spikes, deliberately avoiding VSS: https://www.bitdefender.com/business/support/en/77209-533523-ransomware-prevention-and-mitigation.html
- Network Threat Prevention: exploits, botnet URLs, brute force.
- Anti-cryptomining and vulnerability assessment.
- Web attack prevention, anti-phishing, anti-fraud, scam protection, antispam and the TrafficLight extension.
- Rescue Environment.
- VPN (200 MB/day), password manager, anti-tracker.
- Webcam and microphone monitor, Safepay banking browser, firewall, Wi-Fi Security Advisor.
- File shredder, anti-theft, and parental control on family plans.

**Bitdefender Premium / Ultimate tiers** (https://www.bitdefender.com/en-us/consumer/ultimate-security)
- Premium adds unlimited Premium VPN and the password manager.
- Ultimate adds Digital Identity Protection (breach alerts) and US Identity Theft Protection with $1-2M insurance, run by IdentityForce/TransUnion.

**Kaspersky Premium** (https://me.kaspersky.com/premium; System Watcher: https://support.kaspersky.com/help/Kaspersky/Win21.22/en-US/68174.htm)
- Antivirus, firewall, ransomware and cryptomining protection.
- System Watcher with rollback of malicious actions, and Exploit Prevention.
- Network Attack Blocker: https://support.kaspersky.com/KTS/2018/en-US/all-in-one.htm
- Safe Money browser, unlimited VPN, tracker and ad blocking.
- Password manager, data-leak checker, identity-theft and dark-web check, remote-access blocking.
- Wi-Fi/smart-home scan, performance and disk tools, expert virus removal.

**ESET HOME Security Essential / Premium / Ultimate** (https://eset.com/us/home/learn-more-about-antivirus-technology-for-windows, https://help.eset.com/esu/latest/en-US/, https://www.eset.com/us/protection-plans-consideration-buy/)
- LiveGrid reputation, HIPS, Advanced Memory Scanner, Exploit Blocker, Ransomware Shield.
- UEFI Scanner, brute-force protection, botnet protection via network signatures.
- Firewall, Network Inspector, SSL web filtering, anti-phishing, email scanning and antispam.
- Banking & Payment Protection, device control, webcam protection, parental control, anti-theft, Gamer mode.
- Premium adds the LiveGuard cloud sandbox, password manager and Secure Data encryption.
- Ultimate adds unlimited VPN (including router VPN), Identity Protection and Ransomware Remediation (backup and restore).

**Norton 360 Standard / Deluxe / Advanced / LifeLock** (https://www.norton.com/products/norton-360-deluxe, https://us.norton.com/products/norton-360-lifelock-ultimate-plus)
- Antivirus, Smart Firewall (inbound and outbound), Safe Web, Genie AI scam protection.
- Secure VPN, password manager, Dark Web Monitoring, SafeCam.
- PC Cloud Backup, parental control, Privacy Monitor.
- LifeLock Ultimate Plus adds three-bureau credit monitoring, 401(k) and investment alerts, and up to $1M reimbursement.

**McAfee+ Ultimate** (https://www.mcafee.com/en-us/products/mcafee-plus-ultimate.html; https://www.tomsguide.com/computing/internet/online-security/identity-theft-protection/mcafee-plus-review)
- Antivirus, Scam Detector, VPN.
- Full-service Personal Data Cleanup (data-broker removal) and Online Account Cleanup.
- Identity monitoring and restoration, around $2M identity insurance and $25k ransomware insurance.

**Trend Micro Maximum Security** (https://trendmicro.com/en_gb/forHome/products/maximum-security.html)
- AI antivirus and web threat protection.
- Pay Guard browser.
- Folder Shield, which also covers OneDrive, Dropbox and Google Drive sync folders.
- ScamCheck appears only on some regional pages.
- Trend's 2025 Real-World score had 75 false positives.

**F-Secure Total** (https://www.f-secure.com/en/total, https://assets.f-secure.com/p/for-media/f-secure-total-reviewers-guide.pdf)
- DeepGuard behaviour protection.
- Banking Protection, which blocks untrusted network connections during a banking session.
- Unlimited VPN, Password Vault, ID Monitoring and identity-theft assistance.

**Malwarebytes Premium / Privacy / Identity** (https://www.malwarebytes.com/why-us/more-than-a-scanner, https://www.malwarebytes.com/identity-theft-protection)
- Real-time, web, anti-exploit and anti-ransomware layers.
- Browser Guard, Scam Guard, Privacy VPN (WireGuard).
- Dark-web identity monitoring, Personal Data Remover (US), up to $2M insurance.
- No confirmed consumer rollback; that is ThreatDown business only.

**Avast One Essential / Individual / Family / Platinum** (https://support.avast.com/en-us/article/4670, https://www.helpnetsecurity.com/2023/03/11/avast-one-platinum/)
- File, Behavior, Web and Mail Shields, Ransomware Shield, Network Inspector, firewall, Scam Guardian.
- Paid tiers add VPN, breach monitoring, cleanup and driver tools.
- Platinum adds three-bureau credit monitoring, restoration experts and $2M coverage.

**Surfshark One / One+** (https://surfshark.com/one, https://kiplinger.com/personal-finance/what-is-surfshark)
- VPN, antivirus (no firewall), Alert (breach alerts for email, card and ID).
- Private Search, Clean Web (ad and tracker blocking), Alternative ID (persona and masked email).
- One+ adds Incogni data-broker removal and identity-theft support.

**Sophos Home Premium** (https://home.sophos.com/download-pc-security, https://www.tomsguide.com/reviews/sophos-home-premium)
- AI detection, CryptoGuard (needs a 3 GB file cache).
- Exploit prevention, keylogger protection, webcam and mic alerts.
- Banking protection, web and parental filtering, cloud dashboard.

**Emsisoft Anti-Malware Home** (https://www.emsisoft.com/en/home/antimalware/)
- Dual engine (Emsisoft plus Bitdefender), behaviour blocker with anti-ransomware, web protection, browser extension.
- Rollback is documented only for the business products: https://www.emsisoft.com/en/business/

**Microsoft Defender for individuals** (https://www.microsoft.com/en-us/microsoft-365/microsoft-defender-for-individuals)
- Cross-device dashboard and US identity and credit monitoring.
- The VPN was retired: https://support.microsoft.com/en-us/defender/end-of-support-privacy-protection-vpn-in-microsoft-defender-for-individuals
- It adds no extra Windows protection engine.

---

## 3. What Windows 11 already gives free

**Defender Antivirus core**
- Real-time scanning, behaviour monitoring, cloud protection and download (IOAV) scanning.
- Tamper Protection locks these on and blocks changes to exclusions and the registry: https://learn.microsoft.com/en-us/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection

**SmartScreen and reputation protection** (https://support.microsoft.com/en-us/windows/app-browser-control-in-the-windows-security-app-8f68fb65-ebb4-3cfb-4bd7-ef0f376f3dc3)
- App and file checks, Edge site and download filtering.
- Windows-password phishing protection.
- PUA blocking and Store app checks.

**Smart App Control** blocks untrusted apps using cloud allow-listing. Recent 24H2/25H2 builds let you re-enable it without a reinstall: https://www.neowin.net/news/this-windows-11-feature-no-longer-requires-clean-installing-the-system-to-activate-it/

**Exploit Protection** applies system-wide and per-app mitigations and is on by default (same App & browser control page as above).

**Controlled Folder Access** (https://learn.microsoft.com/en-us/defender-endpoint/controlled-folders)
- Off by default, available on Home.
- Protects user folders and boot sectors, and trusts apps by prevalence and reputation.

**19 ASR rules** (https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)
- Available on any edition, including Home, through PowerShell or Group Policy.
- They cover:
  - Office child processes, code injection and Win32 API calls
  - obfuscated scripts (via AMSI), and JS/VBS launching downloads
  - LSASS theft, WMI persistence, PsExec/WMI
  - unsigned USB executables and vulnerable drivers
  - email executables, Safe-Mode reboot, impersonated system tools
  - a prevalence/age gate and advanced ransomware protection

**Network Protection** (https://learn.microsoft.com/en-us/defender-endpoint/network-protection)
- Extends SmartScreen and C2 blocking to every process, on all ports.
- Microsoft documents it for Pro and Enterprise.
- It cannot see the domain over QUIC or Encrypted Client Hello.

**Core isolation**
- HVCI is on by default on most new devices.
- The vulnerable-driver blocklist has been on by default since 22H2.
- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules

**Defender Offline** is a WinRE rescue scan: https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-offline

**Windows Firewall** is also built in.

**Hard design rule:** CFA, ASR and Network Protection all need Defender to be the active antivirus with real-time protection on (CFA and Network Protection docs above).
- Our tool must never register as the primary AV. If it did, Defender would go passive and the best free layers would switch off.
- The cheapest real gain is switching on the layers that ship off (CFA, ASR, Network Protection, PUA) and managing their exceptions.

---

## 4. Real protection versus marketing filler

**Moves lab scores (sections 1 and 3):**
- Browser-independent URL and phishing blocking.
- Stronger offline and local detection.
- Behaviour blocking of script, LOLBin and injection chains.
- Ransomware remediation.
- A low false-positive rate.

**Real but barely tested by the labs:**
- Exploit blocker and HIPS.
- Brute-force/RDP protection.
- UEFI scanning.
- Device control.
- Patch scanning.

**Filler for protection scores:**
- Capped VPNs, tune-up and cleaners, driver updaters.
- Shredders, PC anti-theft, antispam.
- Insurance.
- Dark-web, identity and password tools are useful hygiene, but they do not stop malware on the PC.

---

## 5. Premium feature table: how each works and whether we can rebuild it at zero cost

Verdict key:
- **BUILD**: can be fully rebuilt with free components.
- **APPROX**: a useful approximation is possible, but with weaker coverage.
- **IMPOSSIBLE**: impossible without money, a kernel driver, or a regulated data source.

Free components are named with their project URLs.

| # | Premium feature (vendor, tier) | How it works under the hood | Free rebuild path | Verdict |
|---|---|---|---|---|
| 1 | Real-time on-access scanning engine (all) | File-system minifilter driver intercepts open/execute and scans with signatures plus ML | Keep Defender as the engine. A second real-time engine would need a driver and would conflict | IMPOSSIBLE (and pointless) |
| 2 | Cloud reputation / ML verdicts (all; ESET LiveGrid) | Hash/URL prevalence from millions of endpoints | Defender cloud already does this. Add on-demand hash lookups via MalwareBazaar (https://bazaar.abuse.ch) and the VirusTotal public API (free tier is rate-limited and non-commercial: https://docs.virustotal.com/reference/public-vs-premium-api; check whether internal company use is allowed) | APPROX |
| 3 | Offline second-opinion scanning (closes Defender's 89% offline gap) | Local signatures and heuristics | ClamAV (https://www.clamav.net) plus YARA rules (https://virustotal.github.io/yara/), on demand or scheduled, never real-time | BUILD |
| 4 | Behaviour blocker / HIPS (BD ATD, Kaspersky System Watcher, ESET HIPS, F-Secure DeepGuard, Avast Behavior Shield) | Kernel process, thread and registry callbacks score behaviour chains and block before damage | Sysmon (https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) plus a user-mode ETW consumer running Sigma rules (https://github.com/SigmaHQ/sigma). Alert, or suspend and kill the process. Blocking happens after the fact, not before execution | APPROX |
| 5 | Ransomware rollback / remediation (BD Total, ESET Ultimate, Kaspersky System Watcher) | Minifilter copy-on-write cache of files being modified. Restored when entropy-based detection fires | Canary decoy files plus a watcher that suspends the writer. Versioned backups with Restic (https://restic.net) or Kopia (https://kopia.io) to a store ransomware can't write to. Scheduled VSS snapshots, with vssadmin delete attempts flagged | APPROX (strong in practice) |
| 6 | Protected folders (BD Safe Files, Trend Folder Shield, Avast Ransomware Shield, Sophos CryptoGuard) | Allow-list of apps permitted to write to chosen folders | Turn on Defender CFA, add folders (OneDrive and Dropbox), manage the allowed-app list from our UI | BUILD |
| 7 | Exploit blocker / anti-exploit (ESET, Malwarebytes, Sophos, Kaspersky) | Injected DLLs hook risky APIs in browsers and Office | Windows Exploit Protection per-app profiles (Set-ProcessMitigation) plus Office/Adobe ASR rules | APPROX |
| 8 | Advanced memory scanner (ESET) | Scans process memory after unpacking | On-demand memory scans with pe-sieve (https://github.com/hasherezade/pe-sieve) and YARA | APPROX |
| 9 | Script / fileless protection (AMSI-based, all) | AMSI hands script content to the antivirus | Defender already receives AMSI. Add ASR obfuscated-script and JS/VBS rules, PowerShell script-block logging, and reassign .js/.vbs/.hta to Notepad | BUILD |
| 10 | UEFI / firmware scanner (ESET) | Reads the SPI flash and compares it against known implants | Secure Boot, HVCI and TPM status checks. CHIPSEC (https://github.com/chipsec/chipsec) for advanced users only, since it needs its own driver | APPROX (posture only) |
| 11 | Rescue disk (BD Rescue Environment, Kaspersky) | Boots outside Windows to remove rootkits | Guided Defender Offline (Start-MpWDOScan), plus an optional Linux live USB with ClamAV | BUILD |
| 12 | Web / anti-phishing in every browser (Norton Safe Web, BD, ESET, Trend) | Commercial URL feeds plus page heuristics, via proxy or extension | Defender Network Protection. A local DNS filter such as dnscrypt-proxy (https://github.com/DNSCrypt/dnscrypt-proxy) or AdGuard Home (https://github.com/AdguardTeam/AdGuardHome) fed by URLhaus (https://urlhaus.abuse.ch) and Phishing Army. Our own Chrome/Firefox extension. Free feeds lag the commercial ones | APPROX |
| 13 | AI scam detection (Norton Genie, McAfee Scam Detector, Avast Scam Guardian, Malwarebytes Scam Guard, BD Scam protection) | Cloud LLM/classifier over pasted text, screenshots, links and SMS | "Is this a scam?" checker: a local LLM through Ollama (https://ollama.com) plus URL-list and domain-age checks. No SMS or call reach from a PC | APPROX |
| 14 | Two-way smart firewall (Norton, ESET, BD, Kaspersky) | WFP driver with per-app prompts | Windows Firewall with an outbound-prompt manager. The open-source simplewall (https://github.com/henrypp/simplewall) shows it works through documented WFP APIs without a custom driver | BUILD |
| 15 | Network attack blocker / IPS (Kaspersky NAB, BD Network Threat Prevention, ESET) | Packet inspection driver with exploit signatures | Windows Firewall hardening (close SMB/RDP inbound), Network Protection's C2 blocking, Feodo Tracker IP blocklist (https://feodotracker.abuse.ch) pushed into firewall rules. A full inline IPS needs a packet driver | APPROX |
| 16 | Brute-force protection (ESET, BD) | Counts failed logons and blocks the source | Read Security event 4625 and add a firewall block (the same approach as open-source IPBan: https://github.com/DigitalRuby/IPBan) | BUILD |
| 17 | Wi-Fi / home-network inspector (Avast, ESET, BD, Kaspersky, Trend) | Scans the LAN for devices, open ports, weak router settings and default passwords | Nmap (https://nmap.org) or our own scanner, UPnP check, a default-credential list, new-device alerts from the ARP table | BUILD |
| 18 | Webcam guard (BD, Norton SafeCam, ESET, Sophos, Kaspersky) | Driver-level blocking of camera opens by untrusted apps | Alerts: read the CapabilityAccessManager ConsentStore keys (LastUsedTimeStart/Stop per app) (https://windowsir.blogspot.com/2020/06/plugin-spotlight-consentstore.html; https://gist.github.com/cobryan05/8e191ae63976224a0129a8c8f376adc6). Blocking: per-app for Store apps, global for desktop apps through privacy settings or policy | APPROX |
| 19 | Microphone monitor (BD) | Same mechanism as the webcam guard | Same ConsentStore approach | BUILD (monitoring) |
| 20 | Safe banking browser (BD Safepay, Kaspersky Safe Money, ESET, F-Secure, Trend Pay Guard) | Isolated browser, sometimes on a separate desktop, with anti-keylogging and screenshot protection | Separate hardened Edge or Chromium profile launched with policies: no extensions, forced HTTPS, a bank allow-list, enforced SmartScreen. F-Secure-style blocking of other apps' network connections during the session using firewall rules. No anti-keylogging | APPROX |
| 21 | Anti-keylogger (Sophos) | Hooks the keyboard stack or detects keyboard hooks | Detect SetWindowsHookEx keyboard hooks and Sysmon events. Partial | APPROX (weak) |
| 22 | VPN (all; unlimited in BD Premium, Kaspersky, ESET Ultimate, F-Secure, Surfshark) | Encrypted tunnel to the vendor's server fleet | WireGuard (https://www.wireguard.com) to our own server: a home or office router, or a free cloud VM such as Oracle Cloud Always Free (https://www.oracle.com/cloud/free/). One exit location, not dozens. Router VPN (ESET Ultimate) is also possible | BUILD (one location) |
| 23 | Password manager (all) | Encrypted vault with sync and autofill | KeePassXC (https://keepassxc.org), or self-hosted Vaultwarden (https://github.com/dani-garcia/vaultwarden) with Bitwarden clients. Leaked-password alerts via the Pwned Passwords range API (free, no key) | BUILD |
| 24 | Dark-web / breach monitoring (Norton, BD, Kaspersky, Surfshark Alert, F-Secure, Malwarebytes) | Paid breach and underground data feeds, matched against your emails, cards and IDs | Free without a key: Pwned Passwords and the breach catalogue. Email lookup (/breachedAccount) needs a paid HIBP key (https://haveibeenpwned.com/API/v3). Zero-cost workaround: each person subscribes to HIBP Notify Me (https://haveibeenpwned.com/NotifyMe). Card and ID crawling of underground markets is not possible | APPROX |
| 25 | Identity theft and credit monitoring (LifeLock, McAfee+, Avast Platinum, BD Ultimate, Malwarebytes Identity, Defender for individuals) | Contracts with the US credit bureaus (TransUnion, Equifax, Experian) | Not available. US-only and regulated | IMPOSSIBLE |
| 26 | Identity insurance, restoration agents, ransomware insurance (LifeLock up to $1M, McAfee about $2M plus $25k, BD and Malwarebytes up to $2M) | Underwritten insurance and call centres | Not available | IMPOSSIBLE |
| 27 | Data-broker removal (McAfee Personal Data Cleanup, Surfshark Incogni, Malwarebytes Personal Data Remover, Norton Privacy Monitor) | Staff or automation send opt-outs to hundreds of mostly US brokers | Templated GDPR/CCPA deletion-request generator and a checklist. Manual sending. Low relevance outside the US | APPROX |
| 28 | Anti-tracker / ad blocking (BD Anti-tracker, Kaspersky, Surfshark Clean Web, Malwarebytes Browser Guard) | Filter lists in an extension or DNS | uBlock Origin (https://github.com/gorhill/uBlock) with EasyList/EasyPrivacy, plus DNS blocklists in the local resolver | BUILD |
| 29 | Private search (Surfshark Search) | A search proxy without ads | Point to an existing private engine or self-host SearXNG (https://github.com/searxng/searxng) | BUILD (filler) |
| 30 | Alternative ID / masked email (Surfshark) | Generated persona plus forwarding addresses | Free tiers of SimpleLogin (https://simplelogin.io) or addy.io (https://addy.io), or a catch-all on a company domain, plus a persona generator | APPROX |
| 31 | Vulnerability / patch scanner (BD, Kaspersky, Avast) | Inventory of installed versions checked against a CVE database | `winget upgrade` inventory plus OSV/NVD lookups, one-click updates | BUILD |
| 32 | Driver updater (Avast) | Vendor driver database | Windows Update already handles this. Third-party driver updaters are risky | Pointless |
| 33 | Tune-up / cleanup / Gamer mode (Kaspersky, Avast Cleanup, Norton Utilities, ESET) | Temp cleaning, startup manager, notification suppression | Trivial with built-in APIs (Storage Sense, Task Scheduler, Focus) | BUILD (filler) |
| 34 | File shredder (BD) | Overwrite, then delete | SDelete (https://learn.microsoft.com/en-us/sysinternals/downloads/sdelete) or `cipher /w`. Unreliable on SSDs, where BitLocker is the real answer | BUILD |
| 35 | Encrypted vault (ESET Secure Data) | Encrypted containers or drives | VeraCrypt (https://veracrypt.fr), or BitLocker / BitLocker To Go on Pro | BUILD |
| 36 | Cloud backup (Norton PC Cloud Backup) | Vendor storage | Restic or Kopia to OneDrive (already licensed), a NAS or an office server. Zero cost only if storage already exists | BUILD |
| 37 | Parental control (Norton, BD Family, ESET, Kaspersky) | Web categories, time limits, location | Microsoft Family Safety (free), plus family-filter DNS (for example CleanBrowsing's free family filter: https://cleanbrowsing.org) | APPROX |
| 38 | PC anti-theft locate and lock (BD, ESET) | Agent plus cloud console | Windows "Find my device" (built in) plus BitLocker | BUILD |
| 39 | USB device control (ESET) | Device filter driver allowing or blocking by vendor and ID | ASR "unsigned processes from USB" rule plus Group Policy device-installation restrictions (Pro). An autorun prompt for new media | APPROX |
| 40 | Cloud sandbox (ESET LiveGuard Premium) | Uploads unknown files to a detonation cloud | Windows Sandbox (Pro/Enterprise) for manual "open safely", plus VirusTotal or MalwareBazaar lookups. No automatic cloud verdict | APPROX |
| 41 | Product self-protection (all) | Kernel driver blocks termination | Run as a Windows service with locked ACLs. Rely on Defender's own Tamper Protection for the engine | APPROX |
| 42 | Email scanning / antispam (ESET, BD, Avast Mail Shield) | POP3/IMAP proxy | Mostly webmail now. Defender plus the "executables from email" ASR rule cover attachments | Pointless |
| 43 | Expert remote removal (Kaspersky) | Vendor analysts | The internal helpdesk (us), plus a one-click "collect diagnostics" bundle | APPROX |

---

## 6. Ranked build list: the 20 most valuable features for our tool

Ranking is my judgement: value to protection first, then false-positive risk, then effort.

1. **Defender hardening manager.** Reversibly turns on CFA, Network Protection, PUA, cloud protection "High", and a curated set of ASR rules, Audit first and then Block. (rows 6, 9)
2. **Event viewer and allow-list workflow** for ASR, CFA and Network Protection blocks. This is what makes item 1 livable.
3. **Browser-independent phishing and malware DNS filter**, fed by URLhaus, Phishing Army and Feodo Tracker. (rows 12, 15)
4. **Our own Chrome/Firefox extension:** link and form warnings, plus uBlock-style tracker lists. (rows 12, 28)
5. **Ransomware kit:** canary files, a suspend-the-writer watcher, Restic/Kopia versioned backups, and VSS hardening. (row 5)
6. **Behaviour and LOLBin monitor:** Sysmon plus ETW plus Sigma rules for certutil, mshta, rundll32, encoded PowerShell, and Office spawning shells. (row 4)
7. **Persistence watcher:** Run keys, services, scheduled tasks, WMI subscriptions and startup folders, with diffs and alerts.
8. **Offline second-opinion scanner:** ClamAV and YARA, plus a hash lookup. (rows 2, 3)
9. **Patch and vulnerability scanner** via winget and OSV. (row 31)
10. **Outbound firewall prompt manager** using documented WFP / Windows Firewall APIs. (row 14)
11. **RDP/SMB brute-force blocker.** (row 16)
12. **Safe banking mode:** hardened browser profile plus temporary firewall lockdown of other apps. (row 20)
13. **WireGuard VPN client and our own server config generator.** (row 22)
14. **Password manager integration and Pwned-Passwords audit**, with KeePassXC or Vaultwarden. (rows 23, 24)
15. **Breach-alert onboarding:** HIBP Notify Me for each person, plus a breach-catalogue news feed. (row 24)
16. **Webcam and mic access monitor and alerts** from the ConsentStore. (rows 18, 19)
17. **Home-network inspector and new-device alerts.** (row 17)
18. **Security posture dashboard:** HVCI, the driver blocklist, Smart App Control, SmartScreen, Tamper Protection, BitLocker, Secure Boot, LSA protection, UAC. (row 10)
19. **Exploit Protection per-app profiles and script-host lockdown.** (rows 7, 9)
20. **Incident helper:** guided Defender Offline scan, diagnostics bundle, quarantine review. (rows 11, 43)

## 7. Ten that are impossible or pointless without a kernel driver, paid cloud or regulated data

1. A second real-time on-access engine (needs a minifilter, and conflicts with Defender). (row 1)
2. True write-level ransomware rollback (needs a minifilter copy-on-write cache). (row 5)
3. Kernel self-protection for our own tool. (row 41)
4. An inline network IPS with packet signatures (needs a WFP callout or packet driver). (row 15)
5. HTTPS and webmail content interception, as ESET's SSL filtering does. This is risky, fragile, and breaks ECH and QUIC. (row 12)
6. Device-ID USB blocking without Group Policy (needs a filter driver). (row 39)
7. A global cloud reputation and ML service at vendor scale. It needs millions of endpoints, and its absence is exactly why offline detection lags. (row 2)
8. An automatic cloud detonation sandbox. (row 40)
9. Exploit mitigation by injecting into other processes, HitmanPro.Alert style (needs signed injection and risks crashes). (row 7)
10. Credit monitoring, identity insurance, restoration agents and ransomware insurance, plus true dark-web crawling. These need bureau contracts, underwriters and paid feeds. (rows 24-26)

## 8. Bottom line

- About 25 of the 43 premium features can be fully rebuilt for free, and about 13 more can be usefully approximated.
- What money buys that we cannot rebuild:
  - kernel-level interception
  - planet-scale cloud reputation
  - US credit and insurance services
- The biggest real protection gains come from turning on Defender's own disabled layers, closing the non-Edge phishing gap, and ransomware backups. All three are free.
- None of this changes the rule that Defender must stay the active antivirus. Our tool sits on top of it and must not add false positives.
