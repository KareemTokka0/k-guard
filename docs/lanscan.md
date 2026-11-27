# Network check-up (net scan): integration notes

Module: `engine/lib/lanscan.js`, test: `bin\node.exe tests\lanscan-test.js` (unit tests on fixtures + one live
read-only pass). Runs in the **user agent**, on demand only. A pass takes about 10 s.

## What it does (and never does)
- Reads Windows' own data in one PowerShell call: active interface (lowest default-route metric), IP/prefix,
  gateway, network profile, DNS servers, neighbour table, TCP listeners with process names, and
  `netsh wlan show interfaces` + `netsh wlan show profile name=...` (**never** `key=clear`).
- Ping sweep of the PC's own subnet, capped at the /24 it sits in, private ranges only (10/8, 172.16/12,
  192.168/16). Runs inside ONE PowerShell process with .NET `Ping` (32 at a time, 300 ms, one echo per address),
  not 254 `ping.exe` processes, so the process watcher is not flooded. Then the neighbour table is read again.
- Reverse DNS per device (1.5 s timeout), one `HEAD /` to the router on 80 and one on 443 (2 s), one SSDP
  M-SEARCH for InternetGatewayDevice (2 s).
- Never logs in, never sends credentials, never probes past the local /24, never more than one probe per port.
- Device memory: `%LOCALAPPDATA%\K Guard\lan-devices.json`, `{ networks: { <gatewayMac>: { firstScan, lastScan,
  devices: { <MAC>: { ip, vendor, name, firstSeen, lastSeen } } } } }`. Kept **per network** (keyed by the
  router's MAC) so a laptop moving between home and office does not see every device as new. Devices unseen for
  180 days are forgotten. The first scan of a network flags nothing as new.
- Writes one event: `record('lan-scan', 'info'|'warn', { devices, newDevices, findings: [ids] })`.

## API
```js
const lanscan = require('./lib/lanscan');
const result = await lanscan.run({ timeoutMs: 60000 /* , log: (s) => {} */ });
```
Result:
```js
{
  time, ms, firstScan,
  network: { adapter, media, ssid?, wifiSecurity?: 'open'|'wep'|'wpa-tkip'|'wpa2'|'wpa3'|'unknown', wifiLabel?,
             profile: 'Public'|'Private'|'DomainAuthenticated', profileName, gateway, gatewayMac, dns: [..],
             ip, prefix, subnet, scanned: '192.168.1.0/24', swept,
             router: { http, https, httpStatus, server, redirectsToHttps } | null,
             upnp: { igd, fromGateway } | null },            // network is null when offline
  devices: [{ ip, mac, vendor?, name?, isGateway, isThisPc, firstSeen, new }],
  listening: [{ port, addresses, processes }],                  // only the risky ports
  findings: [{ id, severity, title, detail, fix?: { by: 'user'|'kguard', action?, ar }, devices? }]
}
```
Severities match `scan.js` (`critical`, `danger`, `warn`, `info`), sorted worst first.

Finding ids: `wifi-open`, `wifi-wep`, `wifi-wpa-tkip`, `net-private` (info; danger on open/WEP Wi-Fi),
`dns-unfiltered` (fix `{ by: 'kguard', action: 'dns-quad9' }`), `router-http-only`, `router-hardening`,
`upnp-on`, `listen-3389|5900|23|21|22|5985`, `listen-445` (Public profile only), `lan-first-scan`,
`lan-new-devices` (with `devices: [mac]`), `lan-unknown`, `lan-offline`.

## Dashboard actions to add (agent HTTP API, token-protected like the others)
| action | does | returns |
|---|---|---|
| `lan-scan` | `await lanscan.run({ timeoutMs: 60000 })`; keep the last result in memory; refuse a second run while one is running (`{ busy: true }`) | the result above |
| `lan-last` | last result (or `null`) without scanning | result or null |
| `dns-quad9` | the fix button of `dns-unfiltered` (to be written: strengthening, so no UAC needed only if it can be done per user; `Set-DnsClientServerAddress` needs admin, so route it through `elevate.ps1` or the SYSTEM service) | `{ ok }` |

Suggested rate limit: one `lan-scan` per 60 s. Do **not** schedule it automatically; it pings the whole /24.

## UI section (Arabic, RTL)
Card title: **فحص الشبكة (الواي فاي والراوتر)**
- Button: **افحص الشبكة دلوقتي** — while running: **بنفحص الشبكة… (حوالي 10 ثواني)**
- Header line: `الشبكة: {ssid أو adapter} — التشفير: {wifiLabel} — النوع: {عامة Public | خاصة Private}`
  - Wi-Fi level labels: `wpa3` → **ممتاز (WPA3)**, `wpa2` → **كويس (WPA2)**, `wpa-tkip` → **ضعيف**,
    `wep` → **مكسور (WEP)**, `open` → **مفتوحة من غير باسورد**.
- Small facts row: **الراوتر** {gateway} · **الـ DNS** {dns} · **UPnP** {شغال | مقفول}
- Findings list: same component as the PC check-up (severity colour, title, detail, the fix line, and a button
  only when `fix.by === 'kguard'`: **حوّل لـ Quad9**).
- Devices table, columns: **العنوان (IP)** · **الشركة** · **الاسم** · **أول ظهور** · badges **الراوتر**,
  **الجهاز ده**, **جديد** (orange). Empty vendor → **مش معروف**.
- Footer note: **K Guard بيبص على الشبكة بس: عمره ما بيدخل على الراوتر ولا بيجرّب باسوردات.**

## Open points
- `netsh` keys are parsed in English. On an Arabic-language Windows the Wi-Fi level may come back `unknown`
  (no false alarm, just no Wi-Fi finding). Same for the "Profile" lookup.
- Phones with random MACs per network show as new after they rotate the MAC; the finding text says so.
- Reverse DNS names come from the router's DHCP table and can be stale (the live run named this PC "iPhone").
- `listen-445` on Public does not check the firewall rule; the text says it is likely blocked from outside.
- The OUI list is a small best-effort list (~110 prefixes, 28 vendors); unknown vendor is normal.
