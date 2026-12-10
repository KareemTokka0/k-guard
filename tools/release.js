'use strict';
// Builds one K Guard release into dist\v<version>\ (run through tools\release.ps1, which gives it the private key):
//   kguard-update.json        every file of the install with its SHA-256 and size, and the two packages
//   kguard-update.json.sig    Ed25519 signature of kguard-update.json (base64), made with K Guard's private key
//   kguard-<v>-app.kgpkg      everything except the big runtime files (most updates download only this)
//   kguard-<v>-full.kgpkg     everything
//   K-Guard-<v>/              the same files as a folder, for the setup zip
// The private key comes on stdin (PEM) and is never written anywhere. Upload all of dist\v<version> except the
// folder to the GitHub release v<version>.
//   node tools\release.js [--allow-dirty] [--out dist]  < private-key.pem
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const pkg = require('../engine/lib/pkg');

const ROOT = path.resolve(__dirname, '..');
const args = process.argv.slice(2);
const OUT = path.resolve(ROOT, args.includes('--out') ? args[args.indexOf('--out') + 1] : 'dist');
const VERSION = /VERSION = '([^']+)'/.exec(fs.readFileSync(path.join(ROOT, 'engine', 'lib', 'core.js'), 'utf8'))[1];
// Big files that rarely change: left out of the app package, taken from the running install when unchanged.
const RUNTIME = (rel) => rel === 'bin/node.exe' || rel.startsWith('bin/webview2/');

function git(a) { return execFileSync('git', a, { cwd: ROOT, encoding: 'utf8' }); }
function walk(dir) { return fs.readdirSync(path.join(ROOT, dir), { recursive: true }).map((n) => (dir + '/' + String(n).split(path.sep).join('/'))).filter((rel) => fs.statSync(path.join(ROOT, rel)).isFile()); }

async function main() {
  const dirty = git(['status', '--porcelain', '--', 'engine', 'ui', 'setup', 'install.ps1', 'uninstall.ps1']).trim();
  if (dirty && !args.includes('--allow-dirty')) throw new Error('uncommitted changes (commit first, or --allow-dirty for a local test):\n' + dirty);
  const key = fs.readFileSync(0, 'utf8');
  if (!/BEGIN PRIVATE KEY/.test(key)) throw new Error('no private key on stdin');
  const pubPem = crypto.createPublicKey(crypto.createPrivateKey(key)).export({ type: 'spki', format: 'pem' });
  const pinned = fs.readFileSync(path.join(ROOT, 'engine', 'data', 'update-key.pub'), 'utf8');
  if (pubPem.trim() !== pinned.trim()) throw new Error('this private key does not match engine\\data\\update-key.pub');

  // Tracked files of the app + the runtime in bin\ (not in git: node.exe is downloaded from nodejs.org).
  const tracked = git(['ls-files', '-z', '--', 'engine', 'ui', 'setup']).split('\0').filter(Boolean);
  const rootFiles = ['install.ps1', 'uninstall.ps1', 'Install K Guard.cmd', 'Uninstall K Guard.cmd', 'LICENSE', 'README.md'].filter((f) => fs.existsSync(path.join(ROOT, f)));
  const files = [...new Set([...tracked, ...rootFiles, ...walk('bin')])].filter((rel) => fs.existsSync(path.join(ROOT, rel))).sort();
  for (const rel of files) if (!pkg.safeRel(rel)) throw new Error('file name not allowed in a package: ' + rel);
  for (const need of ['bin/node.exe', 'engine/update-apply.js', 'engine/data/update-key.pub']) if (!files.includes(need)) throw new Error('missing ' + need);

  const r = await build({ root: ROOT, files, version: VERSION, privPem: key, out: OUT, commit: git(['rev-parse', 'HEAD']).trim(), tree: true });
  console.log(JSON.stringify(r));
}

// The release itself (also used by tests\update-test.js with a test key and a temporary folder).
async function build({ root, files, version, privPem, out, commit = '', tree = false }) {
  const priv = crypto.createPrivateKey(privPem);
  const pinned = fs.readFileSync(path.join(root, 'engine', 'data', 'update-key.pub'), 'utf8');
  const dir = path.join(out, 'v' + version);
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  const full = await pkg.pack(root, files, path.join(dir, `kguard-${version}-full.kgpkg`));
  const appFiles = files.filter((rel) => !RUNTIME(rel));
  const app = await pkg.pack(root, appFiles, path.join(dir, `kguard-${version}-app.kgpkg`));
  const manifest = {
    product: 'K Guard', version, published: new Date().toISOString(), commit,
    files: Object.fromEntries(full.files.map((f) => [f.path, { sha256: f.sha256, size: f.size }])),
    packages: {
      app: { name: `kguard-${version}-app.kgpkg`, sha256: app.sha256, size: app.size, files: appFiles },
      full: { name: `kguard-${version}-full.kgpkg`, sha256: full.sha256, size: full.size, files }
    }
  };
  const bytes = Buffer.from(JSON.stringify(manifest, null, 1));
  const sig = crypto.sign(null, bytes, priv).toString('base64');
  if (!crypto.verify(null, bytes, crypto.createPublicKey(pinned), Buffer.from(sig, 'base64'))) throw new Error('signature check failed');
  fs.writeFileSync(path.join(dir, 'kguard-update.json'), bytes);
  fs.writeFileSync(path.join(dir, 'kguard-update.json.sig'), sig + '\n');
  // The plain folder, for the setup zip (tools\release.ps1 zips it).
  if (tree) {
    const t = path.join(dir, `K-Guard-${version}`);
    for (const rel of files) { const d = path.join(t, ...rel.split('/')); fs.mkdirSync(path.dirname(d), { recursive: true }); fs.copyFileSync(path.join(root, rel), d); }
  }
  return { version, dir, files: files.length, app: { size: app.size }, full: { size: full.size } };
}

if (require.main === module) main().catch((e) => { console.error('release failed: ' + e.message); process.exit(1); });
module.exports = { build };
