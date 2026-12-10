# K Guard

A Windows security guardian that sits **on top of Microsoft Defender**. It turns on Windows' strongest built-in
protections, watches for the infostealer chains that ordinary antivirus misses, and stops you *before* a risky
action (running `Setup.exe` from a cracked-games archive). Part of the **K family** by
[Kareem Waheed](https://www.linkedin.com/in/kareemtokka/), next to [K Downloader](https://github.com/KareemTokka0/k-downloader).

> Arabic interface (Egyptian Arabic) with an English switch. Built for internal use first: tested on the author's
> and colleagues' PCs, not a commercial product.

## What it does
- **Defender, hardened.** Attack Surface Reduction rules, Controlled Folder Access (ransomware folders you pick in
  the app), Network Protection, PUA blocking, and a keeper that puts them back if something switches them off.
- **Process guard.** Watches program starts and suspends chains such as *archive temp folder → script engine →
  LOLBin → credential read → persistence*; asks you in plain Arabic, safe choice first.
- **Download and archive guard.** Inspects files the moment they finish downloading, including inside archives,
  and recognises cracked-software marks.
- **Credential guard.** A SYSTEM service watches who reads browser password and cookie files.
- **Smart firewall.** Blocks unknown programs from user-writable folders that talk to raw IP addresses.
- **Camera and microphone guard, USB guard, game mode, password vault (with change-password helper),
  browser shield (uBlock Origin Lite via policy), full uninstaller, updater, exceptions center.**
- **K family trust.** Recognises the official K Downloader by the SHA-256 checksums its GitHub releases publish
  (`latest.json`, `files.json`), never by name.

## Design rules
- **No unsigned binaries.** The engine is Node.js (`bin/node.exe`, signed by the OpenJS Foundation) plus
  PowerShell scripts. No npm dependencies.
- **Defender stays the antivirus.** K Guard never registers with Security Center.
- **Weakening needs UAC.** Allowing an app, adding an exclusion or turning a layer off always goes through an
  administrator prompt, so malware running as the user cannot do it.
- **Rare, specific alerts** that name the exact file, where it came from and why it is dangerous.

## Install
Download the repository, put Node.js 22 (`node.exe`, official signed build) in `bin\`, then run
`Install K Guard.cmd` (it asks for administrator rights once and runs a self-test). `Uninstall K Guard.cmd`
removes everything and restores Windows' previous settings.

## Tests
```
bin\node.exe tests\run.js
bin\node.exe tests\sim\incident.js
```
The simulator replays a real infostealer chain with harmless stand-ins. **No real malware is ever used.**

## License
MIT © 2026 Kareem Waheed. Fonts in `ui/fonts` are under the SIL Open Font License; the WebView2 libraries in
`bin/webview2` are Microsoft's (see their `LICENSE.txt`).
