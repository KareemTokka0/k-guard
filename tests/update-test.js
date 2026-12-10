'use strict';
// Self-update tests (no admin, no network, no real install): a temporary "Program Files\K Guard", a test key pair,
// releases built by tools\release.js into a temporary folder, and engine\update-apply.js run for real in its test
// mode (task and process control replaced by a stand-in). bin\node.exe tests\update-test.js
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');
const { spawnSync } = require('child_process');

const REPO = path.resolve(__dirname, '..');
const pkg = require('../engine/lib/pkg');
const su = require('../engine/lib/selfupdate');
const { build } = require('../tools/release');

const results = [];
const t = async (name, fn) => {
  try { const r = await fn(); results.push(true); console.log('PASS ', name, r ? '- ' + r : ''); }
  catch (e) { results.push(false); console.log('FAIL ', name, '-', e && e.message); }
};
const assert = (c, m) => { if (!c) throw new Error(m || 'assertion failed'); };
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'kguard-update-'));
const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
const PRIV = privateKey.export({ type: 'pkcs8', format: 'pem' });
const PUB = publicKey.export({ type: 'spki', format: 'pem' });
const other = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' });

// A minimal K Guard tree of one version. The applier must be the real one: it is what runs the update.
function makeTree(dir, version, { node = 'node-runtime-v1', extra = {} } = {}) {
  const files = {
    'bin/node.exe': node,
    'bin/webview2/WebView2Loader.dll': 'webview',
    'engine/system.js': `// system ${version}`,
    'engine/agent.js': `// agent ${version}`,
    'engine/lib/core.js': `const VERSION = '${version}';`,
    'engine/data/update-key.pub': PUB,
    'ui/index.html': `<p>${version}</p>`,
    'install.ps1': '# install',
    ...extra
  };
  for (const [rel, body] of Object.entries(files)) { const f = path.join(dir, ...rel.split('/')); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, body); }
  const apply = path.join(dir, 'engine', 'update-apply.js'); fs.copyFileSync(path.join(REPO, 'engine', 'update-apply.js'), apply);
  return [...Object.keys(files), 'engine/update-apply.js'].sort();
}
async function release(version, opts = {}) {
  const src = path.join(TMP, 'src-' + version + (opts.tag || ''));
  fs.rmSync(src, { recursive: true, force: true });
  const files = makeTree(src, version, opts);
  const out = path.join(TMP, 'rel-' + version + (opts.tag || ''));
  await build({ root: src, files, version, privPem: opts.key || PRIV, out });
  return path.join(out, 'v' + version);
}
function install(version, opts) {
  const root = path.join(TMP, 'PF-' + Math.random().toString(36).slice(2, 8), 'K Guard');
  const data = path.join(TMP, 'PD-' + Math.random().toString(36).slice(2, 8));
  fs.mkdirSync(data, { recursive: true });
  makeTree(root, version, opts);
  fs.writeFileSync(path.join(data, 'install.json'), JSON.stringify({ version }));
  return { root, data };
}
// Runs the staged applier like the "K Guard\Update" task would, in test mode.
function testLauncher({ root, dataDir, dir, from, to }) {
  const r = spawnSync(process.execPath, [path.join(dir, 'engine', 'update-apply.js'), '--root', root, '--data', dataDir, '--staged', dir, '--from', from, '--to', to],
    { env: { ...process.env, KG_UPDATE_TEST: '1', KG_UPDATE_TEST_WAIT: '1500' }, encoding: 'utf8', timeout: 60000 });
  testLauncher.last = r.status; testLauncher.out = (r.stdout || '') + (r.stderr || '');
  if (process.env.KG_DEBUG) console.log(testLauncher.out);
}
const check = (inst, source, current) => {
  fs.writeFileSync(path.join(inst.data, 'update-config.json'), JSON.stringify({ source }));
  return su.checkAndApply({ root: inst.root, dataDir: inst.data, current, launcher: async (a) => testLauncher(a) });
};
const events = (inst) => { try { return fs.readFileSync(path.join(inst.data, 'system-events.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)); } catch { return []; } };
const read = (inst, rel) => fs.readFileSync(path.join(inst.root, ...rel.split('/')), 'utf8');

(async () => {
  await t('package: only safe paths inside the install', () => {
    for (const ok of ['engine/agent.js', 'bin/node.exe', 'ui/fonts/Changa-Bold.ttf', 'install.ps1', 'setup/setup.ps1']) assert(pkg.safeRel(ok), 'refused ' + ok);
    for (const bad of ['../x.js', 'engine/../../x', 'C:/x', 'engine\\x.js', '/engine/x', 'versions/0.9.0/x', 'evil.exe', 'engine//x', 'engine/x.', 'engine/./x']) assert(!pkg.safeRel(bad), 'accepted ' + bad);
  });

  await t('package: a file that escapes the folder or is not in the signed list is refused', async () => {
    const body = Buffer.from('owned');
    const header = Buffer.from(JSON.stringify({ files: [{ path: '../../escape.txt', size: body.length, sha256: crypto.createHash('sha256').update(body).digest('hex') }] }));
    const len = Buffer.alloc(4); len.writeUInt32LE(header.length);
    const evil = path.join(TMP, 'evil.kgpkg'); fs.writeFileSync(evil, zlib.gzipSync(Buffer.concat([Buffer.from('KGPKG1\n'), len, header, body])));
    let err = null; try { await pkg.unpack(evil, path.join(TMP, 'unpack1', 'x'), () => ({ size: body.length, sha256: 'x' })); } catch (e) { err = e; }
    assert(err && /not in the signed manifest/.test(err.message), 'escape accepted: ' + (err && err.message));
    assert(!fs.existsSync(path.join(TMP, 'escape.txt')) && !fs.existsSync(path.join(TMP, 'unpack1', 'escape.txt')), 'file written');
  });

  const rel2 = await release('0.2.0');
  await t('good update: verified, small package (runtime reused), files swapped, old version kept for rollback', async () => {
    const inst = install('0.1.0');
    const r = await check(inst, rel2, '0.1.0');
    assert(r.status === 'applying' && r.package === 'app', JSON.stringify(r));
    assert(testLauncher.last === 0, 'applier exit ' + testLauncher.last);
    assert(read(inst, 'engine/lib/core.js').includes("'0.2.0'") && read(inst, 'ui/index.html').includes('0.2.0'), 'not swapped');
    assert(read(inst, 'bin/node.exe') === 'node-runtime-v1', 'runtime changed');
    assert(fs.readFileSync(path.join(inst.root, 'versions', 'rollback-0.1.0', 'engine', 'lib', 'core.js'), 'utf8').includes("'0.1.0'"), 'no rollback copy');
    const st = JSON.parse(fs.readFileSync(path.join(inst.data, 'update-state.json'), 'utf8'));
    assert(st.installed === '0.2.0' && !st.applying, 'state ' + JSON.stringify(st));
    assert(JSON.parse(fs.readFileSync(path.join(inst.data, 'install.json'), 'utf8')).version === '0.2.0', 'install.json');
    assert(events(inst).some((e) => e.type === 'update' && e.action === 'updated' && e.to === '0.2.0'), 'no updated event');
    assert(fs.readFileSync(path.join(inst.data, 'test-tasks.log'), 'utf8').trim().split('\n').join(',') === 'stop,start', 'tasks');
    assert(!fs.existsSync(path.join(inst.root, 'engine.new')), 'leftover engine.new');
    // Running again: nothing to do.
    const again = await su.checkAndApply({ root: inst.root, dataDir: inst.data, current: '0.2.0', launcher: async () => { throw new Error('must not launch'); } });
    assert(again.status === 'up-to-date', JSON.stringify(again));
    return 'app package ' + JSON.parse(fs.readFileSync(path.join(rel2, 'kguard-update.json'))).packages.app.size + ' bytes';
  });

  await t('a release signed with another key is refused, nothing staged', async () => {
    const fake = await release('0.3.0', { key: other, tag: '-otherkey' }).catch((e) => e);
    // build() itself refuses a key that does not match the pinned public key...
    assert(fake instanceof Error && /signature check failed/.test(fake.message), 'build accepted the wrong key');
    // ...and the updater refuses a manifest changed after signing.
    const forged = path.join(TMP, 'forged'); fs.cpSync(rel2, forged, { recursive: true });
    const m = JSON.parse(fs.readFileSync(path.join(forged, 'kguard-update.json'), 'utf8')); m.version = '0.9.9';
    fs.writeFileSync(path.join(forged, 'kguard-update.json'), JSON.stringify(m, null, 1));
    const inst = install('0.1.0');
    const r = await check(inst, forged, '0.1.0');
    assert(r.status === 'refused' && r.reason === 'bad-signature', JSON.stringify(r));
    assert(!fs.existsSync(path.join(inst.root, 'versions')), 'staged something');
    assert(read(inst, 'engine/lib/core.js').includes("'0.1.0'"), 'changed');
  });

  await t('an older signed release is never installed (no downgrade)', async () => {
    const inst = install('0.5.0');
    const r = await check(inst, rel2, '0.5.0');
    assert(r.status === 'up-to-date', JSON.stringify(r));
    assert(read(inst, 'engine/lib/core.js').includes("'0.5.0'"), 'downgraded');
  });

  await t('a package changed after signing is refused before anything is unpacked', async () => {
    const bad = path.join(TMP, 'badpkg'); fs.cpSync(rel2, bad, { recursive: true });
    const p = path.join(bad, 'kguard-0.2.0-app.kgpkg'); const b = fs.readFileSync(p); b[b.length - 20] ^= 0xff; fs.writeFileSync(p, b);
    const inst = install('0.1.0');
    const r = await check(inst, bad, '0.1.0');
    assert(r.status === 'error' && /checksum differs/.test(r.error), JSON.stringify(r));
    assert(read(inst, 'engine/lib/core.js').includes("'0.1.0'"), 'changed');
  });

  await t('a new version that does not start is rolled back and not tried again', async () => {
    const rel3 = await release('0.3.0', { extra: { 'engine/broken': 'crashes at start' } });
    const inst = install('0.1.0');
    const r = await check(inst, rel3, '0.1.0');
    assert(r.status === 'applying', JSON.stringify(r));
    assert(testLauncher.last === 2, 'applier exit ' + testLauncher.last);
    assert(read(inst, 'engine/lib/core.js').includes("'0.1.0'") && !fs.existsSync(path.join(inst.root, 'engine', 'broken')), 'not rolled back');
    const st = JSON.parse(fs.readFileSync(path.join(inst.data, 'update-state.json'), 'utf8'));
    assert(st.bad.includes('0.3.0') && st.last === 'rolled-back', JSON.stringify(st));
    assert(events(inst).some((e) => e.action === 'rolled-back'), 'no rolled-back event');
    const again = await su.checkAndApply({ root: inst.root, dataDir: inst.data, current: '0.1.0', launcher: async () => { throw new Error('must not launch'); } });
    assert(again.status === 'skipped-bad', JSON.stringify(again));
  });

  await t('a changed runtime downloads the full package', async () => {
    const rel4 = await release('0.4.0', { node: 'node-runtime-v2' });
    const inst = install('0.1.0');
    const r = await check(inst, rel4, '0.1.0');
    assert(r.status === 'applying' && r.package === 'full', JSON.stringify(r));
    assert(read(inst, 'bin/node.exe') === 'node-runtime-v2', 'runtime not updated');
  });

  await t('the applier refuses to run from anywhere but the staged copy', () => {
    const inst = install('0.1.0');
    const r = spawnSync(process.execPath, [path.join(inst.root, 'engine', 'update-apply.js'), '--root', inst.root, '--data', inst.data, '--staged', path.join(inst.root, 'versions', '0.2.0'), '--from', '0.1.0', '--to', '0.2.0'], { env: { ...process.env, KG_UPDATE_TEST: '1' } });
    assert(r.status !== 0, 'ran');
    assert(events(inst).some((e) => e.action === 'apply-error' && /staged copy/.test(e.message)), 'no error event');
  });

  await t('the real release key: engine\\data\\update-key.pub is an Ed25519 public key', () => {
    const k = crypto.createPublicKey(fs.readFileSync(path.join(REPO, 'engine', 'data', 'update-key.pub'), 'utf8'));
    assert(k.asymmetricKeyType === 'ed25519', k.asymmetricKeyType);
    assert(!/PRIVATE/.test(fs.readFileSync(path.join(REPO, 'engine', 'data', 'update-key.pub'), 'utf8')), 'private key in the repo');
  });

  fs.rmSync(TMP, { recursive: true, force: true });
  const failed = results.filter((x) => !x).length;
  console.log(`\n${results.length - failed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})();
