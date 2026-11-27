'use strict';
// Where a file came from (the Mark-of-the-Web stream Windows and browsers attach to downloads) and how risky
// that source is.
const fs = require('fs');
const { threats, lower, regexList } = require('./core');

const SITES = new Set(threats.riskyDownloadSites.map(lower));
const SITE_PATTERNS = regexList(threats.riskySitePatterns);

function readZone(file) {
  try {
    const text = fs.readFileSync(file + ':Zone.Identifier', 'utf8');
    const z = {};
    for (const line of text.split(/\r?\n/)) { const i = line.indexOf('='); if (i > 0) z[line.slice(0, i).trim()] = line.slice(i + 1).trim(); }
    return { zone: Number(z.ZoneId), hostUrl: z.HostUrl || null, referrer: z.ReferrerUrl || null, hasMotw: true };
  } catch { return { hasMotw: false }; }
}

const hostOf = (url) => { try { return lower(new URL(url).hostname).replace(/^www\./, ''); } catch { return null; } };

function siteRisk(host) {
  if (!host) return null;
  const parts = host.split('.');
  for (let i = 0; i < parts.length - 1; i++) if (SITES.has(parts.slice(i).join('.'))) return { kind: 'known', host };
  if (SITE_PATTERNS.some((r) => r.test(host))) return { kind: 'pattern', host };
  return null;
}

function sourceRisk(zone) {
  if (!zone || !zone.hasMotw) return null;
  const hosts = [hostOf(zone.hostUrl), hostOf(zone.referrer)].filter(Boolean);
  for (const h of hosts) {
    const r = siteRisk(h);
    if (r && r.kind === 'known') return { code: 'RISKY_SOURCE', weight: 5, ar: `نازل من ${h}، وده موقع معروف بنشر ألعاب وبرامج مكركة، وأغلب ملفاته ملغمة`, detail: h };
  }
  for (const h of hosts) {
    const r = siteRisk(h);
    if (r) return { code: 'SUSPICIOUS_SOURCE', weight: 3, ar: `نازل من ${h}، واسم الموقع شبه مواقع الكراك أو مواقع الإعلانات اللي بتوزع ملفات ملغمة`, detail: h };
  }
  return null;
}

module.exports = { readZone, sourceRisk, siteRisk, hostOf };
