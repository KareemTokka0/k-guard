# K Guard: how this project is built

K Guard (K family, by Kareem Waheed) is a Windows security guardian that sits on top of Microsoft Defender. It
turns on Windows' strongest built-in protections, watches for the infostealer chains that commercial antivirus
misses, and stops the user before a risky action (running Setup.exe from a cracked-games zip). Internal use first
(Karim, colleagues, friends); no public release until Karim says it is proven.

## Design rules
- **No unsigned binaries.** The engine is Node.js (`bin/node.exe`, signed by the OpenJS Foundation) plus
  PowerShell scripts (Microsoft-signed host). We never ship an exe we compiled, so ASR's prevalence rule and Smart
  App Control never block K Guard itself. No npm dependencies (supply-chain rule: zero-tolerance installs).
- **Defender stays the antivirus.** K Guard never registers with Security Center; doing so would switch Defender's
  ASR, Controlled Folder Access and Network Protection off.
- **Weakening needs UAC.** Anything that lowers protection (allow an app, add an exclusion, turn a layer off,
  release a quarantined file, let a suspended program continue) goes through an elevated prompt or the Windows
  Security UI. Malware running as the user cannot click a UAC prompt on the secure desktop. Strengthening is free.
- **Rare, specific alerts.** Alert only on high-confidence signals or chains. Every alert names the exact file,
  where it came from and why it is dangerous, in Egyptian Arabic, with the safe choice as the default button.
- **Behaviour over names.** Rules look at chains (archive temp path -> script engine -> LOLBin -> credential read
  -> persistence), not malware names.

## Layout
- `engine/agent.js` user-level agent: archive guard, process watcher (suspend/kill), persistence watcher, file
  watcher, posture scan, dashboard HTTP on 127.0.0.1 with a random token.
- `engine/system.js` SYSTEM service (task `K Guard\System`): credential-file guard (Security 4663), Defender
  keeper (re-applies a weakened profile at most every 30 min, removes unapproved exclusions), ASR/CFA auto-trust
  for well-known signers (never script hosts or anything in C:\Windows), audit-rule refresh, agent watchdog.
- `engine/lib/` the logic: `procguard` (process chains), `archive` (inside archives), `filewatch` (Downloads and
  AppData), `persist` (auto-starts), `cracked` (cracked games/programs by crack-group marks), `scan` (check-up),
  `sandbox` (Windows Sandbox), `quarantine`, `decide` (alerts, UAC for "allow"). `engine/data/` threat lists.
- `setup/setup.ps1` the setup window (WPF, Arabic/English, one UAC, progress from `install.ps1 -StatusFile`); `Install K Guard.cmd` /
  `Uninstall K Guard.cmd` open it hidden. `install.ps1` / `uninstall.ps1` do the work; Apps & features entry.
- Self-update: `engine/lib/selfupdate.js` (SYSTEM service, Ed25519-signed `kguard-update.json` from GitHub releases,
  key pinned in `engine/data/update-key.pub`), `engine/lib/pkg.js` (.kgpkg), `engine/update-apply.js` (swap + rollback,
  runs as task `K Guard\Update`). `tools/release.ps1` builds a release; the private key is DPAPI-protected on Karim's PC
  only (`tools/release-key.ps1`), never in the repo.
- `engine/lib/requests.js` request channel: the agent asks the SYSTEM service for strengthening actions (no UAC);
  the service re-validates every request. Weakening never goes through it.
- `engine/ps/` PowerShell: `worker.ps1` (long-lived RPC: signatures, suspend, kill, process info),
  `watch-proc.ps1` (process start events), `dialog.ps1` (Arabic alert window), `harden.ps1` (admin: apply or
  restore the Defender/Windows profile), `elevate.ps1` (UAC-confirmed weakening actions).
- `ui/` dashboard (Arabic, RTL). `tests/` unit tests and a safe incident simulator (no real malware ever).
- Runtime data: `%LOCALAPPDATA%\K Guard` (events.jsonl, state, quarantine).

## Testing
- `bin\node.exe tests\run.js` runs unit tests; `bin\node.exe tests\sim\incident.js` replays the Oct 2026
  incident chain with harmless stand-ins and checks that every stage is caught.
- Never download or run real malware. The simulator builds its own harmless files.
- Every `.ps1` must be saved as UTF-8 **with BOM**: Windows PowerShell 5.1 reads BOM-less scripts as ANSI and breaks the Arabic. `tests/run.js` checks it.
- Reply to Karim in Egyptian Arabic.
