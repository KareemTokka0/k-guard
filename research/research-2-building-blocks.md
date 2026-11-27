# Research 2: Building blocks for a free, open-source Windows "security guardian"

Scope: what a Node.js/Electron + PowerShell app can drive on Windows 10/11 without a kernel driver, sitting on top of Microsoft Defender. Researched 27 Nov 2026. Items marked [verify] were cited from canonical docs but not re-read in this pass.

---

## 1. Driving Microsoft Defender from user mode

**What the app can call (all need admin for writes; reads mostly work unelevated):**

- **PowerShell module `Defender`**: `Get-MpComputerStatus` (fields `AMRunningMode`, `RealTimeProtectionEnabled`, `IsTamperProtected`, `AntivirusSignatureAge`), `Get-MpPreference`, `Set-MpPreference`, `Add-MpPreference`, `Start-MpScan -ScanType CustomScan -ScanPath <file>`, `Get-MpThreatDetection`. `AMRunningMode` reads `Normal`, `Passive` or `EDR Block Mode` when Defender is enabled. https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility
- **Settings worth switching on** [verify parameter pages]: `-PUAProtection Enabled`, `-CloudBlockLevel High|HighPlus|ZeroTolerance`, `-CloudExtendedTimeout 50`, `-MAPSReporting Advanced`, `-SubmitSamplesConsent SendSafeSamples`, `-EnableControlledFolderAccess Enabled` (+ `Add-MpPreference -ControlledFolderAccessAllowedApplications`), `-EnableNetworkProtection Enabled`. https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- **ASR rules**: these work on **any edition that ships Defender, Home included**, set locally by PowerShell or Group Policy; no Defender for Endpoint licence needed. Syntax: `Add-MpPreference -AttackSurfaceReductionRules_Ids <GUID> -AttackSurfaceReductionRules_Actions Enabled|AuditMode|Warn`. Source: https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference. The GUIDs that matter most for this product:
  - `01443614-cd74-433a-b99e-2ecdc07bfc25` Block executables unless they meet prevalence, age or trusted-list criteria (needs cloud protection). This is the closest built-in answer to "unknown Setup.exe from a cracked-games zip".
  - `d3e037e1-3eb8-44c8-a917-57927947596d` Block JS/VBScript from launching downloaded executables
  - `5beb7efe-fd9a-4556-801d-275e5ffc04cc` Block potentially obfuscated scripts
  - `c1db55ab-c21a-4637-bb3f-a12568109d35` Advanced ransomware protection
  - `9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2` Block credential stealing from LSASS (not needed when LSA protection is on)
  - `e6db77e5-3df2-4cf1-b95a-636979351e5b` Block persistence through WMI event subscription
  - `56a863a9-875e-4185-98a7-b882c64b5ce5` Block abuse of vulnerable signed drivers
  - `c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb` Block use of copied or impersonated system tools. This covers a renamed or relocated MSBuild.exe.
  - `b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4` Block untrusted or unsigned processes from USB
  - The Office rules (`d4f940ab…`, `3b576869…`, `75668c1f…`, `92e97fa1…`), the Adobe Reader child-process rule `7674ba52…` and the email rule `be9ba2d9…`
  - Caveats: user pop-ups for several rules only appear at cloud level High or above. `Warn` mode is not supported on the LSASS rule or the Office-injection rule.
- **MpCmdRun.exe** (`%ProgramFiles%\Windows Defender\MpCmdRun.exe`) [verify]: `-Scan -ScanType 3 -File "<path>" -DisableRemediation` for an on-demand verdict without deleting anything (exit code 2 means threat found), `-SignatureUpdate`, `-Restore -ListAll`, `-GetFiles`. https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus
- **Event log to tail**: `Microsoft-Windows-Windows Defender/Operational` [verify IDs]. 1116 = malware detected, 1117 = action taken, 1006/1007 = older detection/action IDs, 5001 = real-time protection disabled, 5007 = configuration changed (the tamper signal to watch), 1121/1122 = ASR block/audit, 1123/1124 = Controlled Folder Access block/audit, 1125/1126 = Network Protection. Node can tail these with `Get-WinEvent -FilterHashtable` or with `wevtutil qe /f:xml`. https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus
- **Tamper Protection** silently rejects changes to protected settings made through PowerShell, the registry or GPO. https://learn.microsoft.com/en-us/answers/questions/3941678/defender-not-disabled-with-third-party-av-still-pa
- **AMSI from user mode**: any process can `LoadLibrary("amsi.dll")` and call `AmsiInitialize`, `AmsiOpenSession`, `AmsiScanBuffer`/`AmsiScanString` and `AmsiResultIsMalware`. The installed provider makes the verdict (Defender's provider is MpOav.dll). From Node this works through an FFI library (koffi) or a small N-API addon. This gives the app an on-demand Defender verdict for script text or extracted buffers without writing them to disk. https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-amsiscanbuffer , https://redcanary.com/blog/threat-detection/amsi/
- **Windows Security Center**:
  - Reading it is free: WMI `root\SecurityCenter2` → `AntiVirusProduct`, `FirewallProduct` [verify].
  - Registering as an AV is gated. Microsoft's Artifact Signing FAQ says apps that interact with WSC must carry the /INTEGRITYCHECK bit and an Artifact Signing signature; *"without the Artifact Signing signature, you can't register with the WSC, and Windows Defender runs in parallel."* https://learn.microsoft.com/en-us/azure/artifact-signing/faq
  - The ELAM and anti-malware PPL APIs require membership of the Microsoft Virus Initiative (MVI). https://learn.microsoft.com/en-us/windows-hardware/drivers/install/elam-prerequisites
  - MVI requires a real-time AV product with independent lab certification (AV-TEST or AV-Comparatives). https://learn.microsoft.com/en-us/defender-xdr/virus-initiative-criteria
  - **Conclusion: do not register as an AV. Stay a companion app and keep Defender as the primary engine.**
- **When Avast or another AV is installed** (Win10/11, no Defender for Endpoint): Defender goes to **Disabled mode** automatically. If Smart App Control is On or in Evaluation, it goes to Passive instead. In disabled mode Microsoft lists **no** real-time protection, cloud protection, Network Protection, ASR, Controlled Folder Access, PUA protection or scanning. In passive mode, file scanning and signature updates still work but nothing is remediated. Defender re-enables itself when the third-party AV expires or is uninstalled. https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility
  - **Product implication:** detect this state (`AMRunningMode` plus SecurityCenter2) and switch the app to "advisor mode". Features that do not depend on Defender stay on: SmartScreen, firewall rules, App Control/AppLocker, DNS filtering, YARA/ClamAV scans, Sysmon telemetry. Smart App Control On keeps Defender in passive mode, so on-demand scans still work.

## 2. Free and open-source engines and feeds

| Component | What it gives | Licence / limits | Source |
|---|---|---|---|
| ClamAV (clamd/clamscan, Windows build) | Second-opinion scanner, YARA-capable | GPLv2. A Splunk test on 416,561 MalwareBazaar samples found **59.94% detected**, weak on infostealers and RATs | https://www.splunk.com/en_us/blog/security/how-good-is-clamav-at-detecting-commodity-malware |
| YARA / yara-x | Rule matching on files and memory | BSD-3 [verify] | https://github.com/VirusTotal/yara-x |
| YARA Forge | Curated bundles: core (~5k rules), extended (~10.7k), full (~12.4k) | Mixed upstream licences | https://github.com/YARAHQ/yara-forge/releases , https://yarahq.github.io |
| Neo23x0 signature-base | YARA and IOC rules used by LOKI/THOR | Detection Rule License 1.1 (permissive, attribution required) | https://scancode-licensedb.aboutcode.org/drl-1.1.html |
| Elastic protections-artifacts | High-quality YARA plus endpoint behaviour rules | **Elastic License 2.0**. Nextron leaves it out of YARA Forge for licence reasons. Check ELv2 before bundling | https://github.com/elastic/protections-artifacts , https://www.nextron-systems.com/2025/04/30/yara-forge-rule-sets-now-available-in-thor-cloud-and-thor-cloud-lite/ |
| Sigma (SigmaHQ) | Log rules, convertible with pySigma | DRL 1.1 | https://github.com/SigmaHQ/sigma |
| LOKI / THOR Lite | IOC and YARA scanners. THOR Lite added archive scanning and YARA Forge support in 2025 | LOKI is GPL-3 [verify]. THOR Lite is free but closed and needs registration | https://www.nextron-systems.com/2025/08/13/new-capabilities-in-thor-lite-archive-scanning-and-yara-forge-integration/ |
| capa (Mandiant) | Explains what an EXE does ("steals browser creds", "anti-VM") | Apache-2.0 [verify] | https://github.com/mandiant/capa |
| PE-sieve / HollowsHunter | Finds hollowed or injected processes, user mode | BSD-2 [verify] | https://github.com/hasherezade/pe-sieve |
| Sysmon | Kernel-sourced telemetry from a Microsoft-signed driver; the app needs no driver of its own | Free. **Now a built-in optional feature on Windows 11 / Server 2025**: `Enable-WindowsOptionalFeature -Online -FeatureName Sysmon`, then `sysmon -i <config>` | https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon |
| Sysmon configs | SwiftOnSecurity sysmon-config, Olaf Hartong sysmon-modular | Check each LICENSE [verify] | https://github.com/SwiftOnSecurity/sysmon-config , https://github.com/olafhartong/sysmon-modular |
| osquery | SQL over system state (Run keys, tasks, WMI) | Apache-2.0 / GPL-2 [verify] | https://osquery.io |
| Velociraptor / Wazuh | Fleet DFIR and SIEM. Too heavy for a consumer app; useful for ideas | AGPL-3 / GPL-2 [verify] | https://github.com/Velocidex/velociraptor , https://github.com/wazuh/wazuh |
| ETW from Node | Real-time sessions on `Microsoft-Windows-Kernel-Process` (keywords PROCESS 0x10, IMAGE 0x40). No Node binding exists, so wrap krabsetw (C++) in N-API or run a small .NET sidecar | krabsetw is MIT [verify] and x64 only | https://github.com/microsoft/krabsetw , https://www.ired.team/miscellaneous-reversing-forensics/windows-kernel-internals/etw-event-tracing-for-windows-101 , https://www.elastic.co/security-labs/kernel-etw-best-etw |
| abuse.ch MalwareBazaar / URLhaus / ThreatFox | Hash, URL and IOC lookups and bulk feeds | A **free Auth-Key is required on every API call**. Data is CC0, but commercial or for-profit use "may require" a paid Spamhaus subscription. Fine for a free non-commercial OSS app | https://abuse.ch/terms-of-use/ , https://threatfox.abuse.ch/api/ , https://bazaar.abuse.ch/faq/ |
| VirusTotal public API | Hash reputation | **4 requests/min, 500/day**, *must not be used in commercial products*. Each user should bring their own key; never ship a shared key | https://docs.virustotal.com/reference/public-vs-premium-api |
| Google Safe Browsing v4 | URL reputation (Update API, local hash prefixes) | Free, **non-commercial only**. A URL may be shown as unsafe only if the list was updated within the last 30 minutes. Commercial use goes to Web Risk | https://developers.google.com/safe-browsing/v4/usage-limits , https://developers.google.com/safe-browsing/terms |
| OpenPhish community feed | Phishing URL list | Free subset, updated every few hours; proprietary terms | https://openphish.com/phishing_feeds.html |
| PhishTank | Phishing URL feed | New-user registration closed since 2020, so getting a key is hard | https://en.wikipedia.org/wiki/PhishTank |
| Quad9 9.9.9.9 / Cloudflare 1.1.1.2 | Malware-blocking DNS (DoH/DoT). A 2026 test found 94–100% malware blocking, weaker on phishing | Free | https://quad9.net/service/threat-blocking/ , https://www.ispreview.co.uk/index.php/2026/09/new-study-benchmarks-malware-blocking-by-free-third-party-dns-providers.html |
| Hosts / DNS blocklists | StevenBlack (MIT), hagezi (GPL-3), OISD | Free [verify licences] | https://github.com/StevenBlack/hosts , https://github.com/hagezi/dns-blocklists , https://oisd.nl |
| Have I Been Pwned | Breach lookup by email | **No free key for email search**. Core 1 costs $4.39/month (10 RPM). The Pwned Passwords k-anonymity range API is free | https://haveibeenpwned.com/Subscription |
| Mozilla Monitor | Free breach alerts (HIBP data) | Use as a link-out, not an API [verify] | https://monitor.mozilla.org |

## 3. Attack-surface controls a user-mode tool can switch on

- **Smart App Control**: blocks unknown or unsigned apps, which is the strongest single control against cracked-game Setup.exe files.
  - Builds from April 2026 (26100.8116 and 26200.8116) let admins **toggle it On or Off without reinstalling**.
  - Evaluation mode cannot be re-entered without a reset.
  - The app should read its state and recommend it, not force it. The toggle lives in Windows Security; there is no documented API, so treat it as guidance only [verify].
  - Sources: https://www.neowin.net/news/this-windows-11-feature-no-longer-requires-clean-installing-the-system-to-activate-it/ , https://support.microsoft.com/en-us/topic/what-is-smart-app-control-285ea03d-fa88-4d56-882e-6698afdb7003
- **App Control for Business (WDAC) and AppLocker on Pro**: both are supported on Pro. AppLocker edition checks were removed by KB5024351. Microsoft recommends App Control. A user-mode tool can deploy a signed or unsigned base policy with `CiTool.exe --update-policy` [verify], or AppLocker rules with `Set-AppLockerPolicy`. Use them to deny execution from `%TEMP%\Rar$*`, `%TEMP%\7z*` and `Downloads\*`. https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/feature-availability , https://support.microsoft.com/en-us/topic/kb5024351-removal-of-windows-edition-checks-for-applocker-e3a763c9-6a3e-4d9c-8623-0ffe69046470
- **LOLBins**: Microsoft's list of apps that can bypass App Control (msbuild.exe, mshta.exe, cscript/wscript, regsvr32-style abuse and others) [verify] maps straight onto deny rules. https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/applications-that-can-bypass-appcontrol , https://lolbas-project.github.io
  - Firewall-blocking their outbound traffic is simple: `New-NetFirewallRule -Program C:\Windows\System32\mshta.exe -Direction Outbound -Action Block`.
- **Windows Script Host, VBE, HTA and JS**: set `HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings\Enabled=0` and point the `.js .jse .vbs .vbe .wsf .hta` file types at notepad with `ftype`/`assoc` [verify]. This is Hardentools' approach. https://github.com/hardentools/hardentools
- **Mark-of-the-Web**: read `Get-Content file -Stream Zone.Identifier` (ZoneId=3 plus `HostUrl`/`ReferrerUrl`). Sysmon Event 15 (FileCreateStreamHash) logs it. Warn when 7-Zip or WinRAR versions strip MOTW on extraction [verify]. https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- **Windows Sandbox ("try this installer safely")** (Pro/Enterprise): generate a `.wsb` with `<Networking>Disable</Networking>`, a `<MappedFolder>` with `<ReadOnly>true</ReadOnly>` and a `<LogonCommand>`, then launch it with `Start-Process file.wsb`. https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file
- **Exploit Protection**: `Set-ProcessMitigation -System -Enable DEP,SEHOP,BottomUp` and per-app `-Name x.exe`. https://learn.microsoft.com/en-us/powershell/module/processmitigations/set-processmitigation [verify]
- **Outbound firewall**:
  - Default-deny: `Set-NetFirewallProfile -All -DefaultOutboundAction Block`, plus allow rules.
  - Per-app prompts need either auditing of Security event 5157 (the Windows Firewall Control approach) or WFP from user mode (simplewall; no driver, GPL-3).
  - Fort Firewall and Portmaster ship their **own kernel drivers**. Portmaster is GPL-3; its core is free and SPN costs extra.
  - Sources: https://github.com/henrypp/simplewall , https://github.com/tnodir/fort , https://safing.io/pricing , https://safing.io/blog/2022/04/11/portmaster-vs-simplewall/
- **Memory Integrity (HVCI)**: `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled=1` plus a reboot. Check driver compatibility first [verify]. https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity
- **LSA protection**: `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL=1` [verify]. It makes the LSASS ASR rule redundant (per the ASR reference above). **Credential Guard** is Enterprise/Education only [verify]. https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection
- **Browser**: Chrome policy `SafeBrowsingProtectionLevel=2` (Enhanced), Edge SmartScreen and Windows Enhanced Phishing Protection, set through HKLM policy keys [verify]. https://chromeenterprise.google/policies/#SafeBrowsingProtectionLevel

## 4. Detecting infostealers and cracked-software loaders from user mode

- **Running an EXE straight out of an archive**:
  - Splunk's analytic "Windows Execution from archive temp path" flags binaries started by explorer.exe, winrar.exe or 7zFM.exe from Temp paths with RAR, 7z or ZIP markers. https://research.splunk.com/endpoint/1516a16f-391e-457f-b9a3-a81dfdf218a6/
  - Elastic's rule covers script hosts from `Temp\Rar$*\*` and `Temp\7z*\*`. https://www.elastic.co/guide/en/security/current/windows-script-execution-from-archive.html
  - Implementation: Sysmon Event 1 or ETW Kernel-Process start, matching `\AppData\Local\Temp\(Rar\$|7z|\{?.*\}?\.zip|Temp\d_)`.
  - Better still, intercept earlier. Watch Downloads with `fs.watch` or a USN-journal reader, open archives, list entries with 7-Zip (`7z l -slt`), and flag `Setup.exe` or `*.exe` inside a **password-protected** archive (the 7z output shows `Encrypted = +`), plus a nearby "password.txt".
- **Padded payloads (T1027.001)**:
  - Infostealers inflate files past scanner size limits: StealC v2 to 1 GB in Temp (Jan 2026), OriginBotnet to 400 MB, and VirusTotal's limit is about 650 MB.
  - Heuristic: an EXE over 300 MB whose tail is mostly zeros, or with very low entropy in overlay data. Read the PE header, compare the size of the last section's raw data with the file size, and strip the overlay before scanning or hashing.
  - Sources: https://attack.mitre.org/techniques/T1027/001/ , https://www.sangfor.com/farsight-labs-threat-intelligence/cybersecurity/github-supply-chain-attack-stealc-2-evasion , https://www.gendigital.com/blog/insights/research/goflateloader-delivers-multiple-infostealers
- **Authenticode**:
  - `Get-AuthenticodeSignature` returns `Status` = `Valid|NotSigned|HashMismatch|NotTrusted|UnknownError`. `HashMismatch` means the file was signed and then modified, which is the classic sign of a "signed" cracked installer or a tampered MSBuild.exe.
  - `Valid` does not imply trust.
  - Pair the check with `Get-FileHash` against the known-good hash of `C:\Windows\Microsoft.NET\Framework*\v4.0.30319\MSBuild.exe`, and with the ASR rule `c0033c00…` for copies run from other paths.
  - Sources: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature , https://learn.microsoft.com/dotnet/api/system.management.automation.signaturestatus
- **Browser credential theft**:
  - SigmaHQ `file_access_win_browser_credential_access` and `file_access_win_susp_process_access_browser_cred_files` flag non-browser processes opening `Login Data`, `Local State`, `Cookies` and `Web Data`. https://detection.fyi/sigmahq/sigma/windows/file/file_access/file_access_win_browser_credential_access/
  - Splunk's versions use Security **4663**, which needs object-access auditing plus a SACL on the files (`auditpol /set /subcategory:"File System" /success:enable` and `Set-Acl` with an audit rule). https://research.splunk.com/endpoint/0d32ba37-80fc-4429-809c-0ba15801aeaf , https://research.splunk.com/endpoint/3b1d09a8-a26f-473e-a510-6c6613573657
  - Sysmon has **no file-read event**. Use the 4663 SACL approach or ETW `Microsoft-Windows-Kernel-File` (high volume, so filter in-process).
- **Persistence**:
  - Sysmon 12/13 cover Run/RunOnce, IFEO and Winlogon keys. Sysmon 19/20/21 cover WMI event filters, consumers and bindings.
  - Task Scheduler Operational 106 marks a registered task; Security 4698 marks a created task [verify].
  - Poll diffs with `Get-ScheduledTask`, `Get-CimInstance -Namespace root\subscription __EventFilter` and the Run keys, or with osquery `autoexec`.
- **MSI from Temp**: SigmaHQ `win_msi_install_from_susp_locations` (Application log, MsiInstaller 1040/1042) flags installs from `Windows\Temp`, Desktop and `Users\Public`. User `AppData\Local\Temp` is commented out by default because of false positives. https://detection.fyi/sigmahq/sigma/windows/builtin/application/msiinstaller/win_msi_install_from_susp_locations/
- **Memory**: run PE-sieve or HollowsHunter on demand against any new unsigned process that has made network connections.

## 5. Hard limits and how others position themselves

- **What truly needs a kernel driver**:
  - Synchronous pre-execution **blocking** of arbitrary processes (`PsSetCreateProcessNotifyRoutineEx`)
  - On-access file scanning (filesystem minifilter)
  - Registry-write blocking (`CmRegisterCallbackEx`)
  - Self-protection as an anti-malware PPL (ELAM, MVI only)
  - Custom per-packet firewalling with prompts; WFP callouts. User-mode WFP filters (simplewall) can allow or block but cannot hold a connection while waiting for a prompt [verify].
  - **User-mode substitutes**: App Control/AppLocker and ASR for blocking; Sysmon/ETW for after-the-fact detect-and-kill; Defender for on-access scanning.
- **Signing costs**:
  - Kernel drivers need an EV certificate for the Partner Center dashboard, then attestation signing (Windows 10/11 desktop only, not "Windows Certified") or WHCP/HLK for retail. EV certificates cost a few hundred USD a year [verify]. https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation , https://support.microsoft.com/en-US/Windows/Hardware/Drivers/the-windows-driver-policy
  - User-mode code can use Azure Artifact Signing (formerly Trusted Signing):
    - Basic tier allows 5,000 signatures/month (price not rendered on the page; historically $9.99/month [verify]).
    - Needs a **paid** Azure subscription and organisation or individual identity validation in supported countries.
    - Issues no EV certificates.
    - SmartScreen reputation "builds up automatically".
    - Sources: https://azure.microsoft.com/pricing/details/artifact-signing/ , https://learn.microsoft.com/en-us/azure/artifact-signing/faq
  - **The zero-budget option is SignPath Foundation**: free certificates for OSI-licensed projects whose binaries are built from the public repo. https://signpath.org , https://about.signpath.io/product/open-source
- **How user-mode second layers position themselves**:
  - Hardentools (open source): "disable risky features" toggles; per-user; its ASR step fails when a third-party AV is active. https://github.com/hardentools/hardentools
  - HardeningKitty: PowerShell audit and harden against CIS, Microsoft, STIG and BSI finding lists. https://github.com/scipag/HardeningKitty
  - OSArmor and SysHardener (NoVirusThanks, freeware, closed): rule-based blocking of suspicious process chains [verify]. https://www.ghacks.net/?p=141918
  - simplewall (WFP, no driver), and Portmaster or Fort (own drivers): network layer.
  - CrowdSec: crowd-sourced IP reputation agent (MIT) with a Windows firewall bouncer [verify]. https://github.com/crowdsecurity/crowdsec
  - The common pattern is "complement Defender, never replace it": hardening plus visibility plus coaching, which is the niche this product targets.

---

## Feasibility matrix

| Feature | Free component | Integration from Node / PowerShell | Effort | Value |
|---|---|---|---|---|
| Defender health dashboard and tamper alerts | Defender module, Operational log 5001/5007/1116/1117 | `Get-MpComputerStatus`, `Get-WinEvent` subscription via a PowerShell child process | S | High |
| One-click "strict" profile | ASR GUIDs, CFA, Network Protection, PUA, CloudBlockLevel High | `Set-/Add-MpPreference` (elevated helper); audit mode first | S | Very high |
| Third-party AV detection and advisor mode | SecurityCenter2 WMI, `AMRunningMode` | `Get-CimInstance` | S | High |
| On-demand verdict for a downloaded file | MpCmdRun, AMSI | `MpCmdRun -Scan -ScanType 3 -File`; koffi FFI to amsi.dll | S | High |
| Archive pre-check (encrypted zip with Setup.exe, padding, MOTW, signature) | 7-Zip CLI, PE parsing, `Get-AuthenticodeSignature` | `fs.watch` on Downloads + `7z l -slt` + a JS PE parser | M | Very high (core differentiator) |
| "Run it in Sandbox instead" | Windows Sandbox (Pro) | Generate `.wsb`, `Start-Process` | S | High |
| Block execution from Temp\Rar$/7z/Downloads | App Control / AppLocker | `Set-AppLockerPolicy` or CiTool policy | M | Very high (real blocking) |
| Script-host and LOLBin lockdown | WSH registry, assoc/ftype, firewall rules, ASR c0033c00 | PowerShell | S | High |
| Process, persistence and WMI telemetry | Native Sysmon + sysmon-modular config | Enable the feature, `sysmon -i`, tail the Sysmon log | M | High |
| Browser credential-theft alert | Security 4663 SACL, or ETW Kernel-File | auditpol + Set-Acl, tail 4663; or a krabsetw N-API sidecar | M/L | Very high (infostealers) |
| YARA and second-engine scan | yara-x, YARA Forge core, signature-base, ClamAV | Bundle the CLIs; schedule scans | M | Medium (ClamAV ~60%) |
| Hash and URL reputation | MalwareBazaar, URLhaus, ThreatFox, VirusTotal (user's own key), Safe Browsing | HTTPS from Node with rate limiting | S | Medium/High |
| Malware DNS | Quad9 / 1.1.1.2 DoH, hagezi lists | `Set-DnsClientServerAddress`, `Add-DnsClientDohServerAddress` | S | High |
| Outbound default-deny with prompts | Windows Firewall + 5157 audit (or recommend simplewall) | `Set-NetFirewallProfile`, auditpol, Node prompt UI | L | Medium (prompt fatigue) |
| Memory Integrity, LSA PPL, Smart App Control advice | Built-in | Registry plus reboot; SAC guidance only | S | High |
| Breach check | HIBP Pwned Passwords range (free); email search $4.39/month | k-anonymity SHA-1 prefix call | S | Medium |
| Injected-process sweep | PE-sieve / HollowsHunter | Bundled CLI, JSON output | S | Medium |
| Kernel blocking / registering as AV | Not feasible at zero budget (EV, MVI, lab certification) | — | XL | Out of scope |
| Code signing of the app itself | SignPath Foundation (free for OSS) | CI signing | M | Required for SmartScreen trust |
