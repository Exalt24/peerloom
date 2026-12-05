// Runs the WebAssembly build in headless Chromium and checks what the page reports.
//
//   node wasm/check.cjs <path to peerloom binary> <path to peerloom_wasm.wasm> [out dir]
//
// Needs Playwright with a Chromium build: `npm i playwright` in this folder, or set
// PLAYWRIGHT_MODULE to a folder that holds it. Everything is served from 127.0.0.1.
const http = require('http');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

function loadPlaywright() {
  try { return require('playwright'); } catch (_) { /* fall through */ }
  if (process.env.PLAYWRIGHT_MODULE) return require(process.env.PLAYWRIGHT_MODULE);
  throw new Error('playwright not found: run npm i playwright, or set PLAYWRIGHT_MODULE');
}

const [bin, wasmPath, outArg] = process.argv.slice(2);
if (!bin || !wasmPath) {
  console.error('usage: node wasm/check.cjs <peerloom binary> <peerloom_wasm.wasm> [out dir]');
  process.exit(2);
}
const here = __dirname;
const out = outArg || path.join(here, '..', 'docs');
const work = fs.mkdtempSync(path.join(require('os').tmpdir(), 'peerloom-wasm-'));
const fixtureDir = path.join(work, 'fixture');
fs.mkdirSync(fixtureDir);

// A small generated payload, a torrent for it, and three of its pieces cut out as files.
const pieceLen = 64 * 1024;
execFileSync(bin, ['gen-payload', '--out', path.join(work, 'src'), '--name', 'media', '--seed', '9', '--size-mb', '1', '--files', '2'], { stdio: 'pipe' });
const info = execFileSync(bin, ['make-torrent', '--root', path.join(work, 'src'), '--name', 'media', '--piece-kib', '64', '--out', path.join(fixtureDir, 'media.torrent')]).toString();
const infoHash = /info hash\s+([0-9a-f]{40})/.exec(info)[1];
const pieces = Number(/pieces\s+(\d+) of/.exec(info)[1]);
const payload = Buffer.concat(['audio/part01.bin', 'video/part00.bin'].map((f) => fs.readFileSync(path.join(work, 'src', 'media', f))));
const checkPieces = [0, Math.floor(pieces / 2), pieces - 1];
for (const i of checkPieces) fs.writeFileSync(path.join(fixtureDir, `piece-${i}.bin`), payload.subarray(i * pieceLen, Math.min((i + 1) * pieceLen, payload.length)));
fs.writeFileSync(path.join(fixtureDir, 'fixture.json'), JSON.stringify({ info_hash: infoHash, pieces, check_pieces: checkPieces }));

const types = { '.html': 'text/html', '.wasm': 'application/wasm', '.json': 'application/json' };
const server = http.createServer((req, res) => {
  const url = decodeURIComponent(req.url.split('?')[0]);
  let file;
  if (url === '/' || url === '/index.html') file = path.join(here, 'index.html');
  else if (url === '/peerloom_wasm.wasm') file = wasmPath;
  else if (url.startsWith('/fixture/')) file = path.join(fixtureDir, path.basename(url));
  if (!file || !fs.existsSync(file)) { res.writeHead(404); res.end(); return; }
  res.writeHead(200, { 'content-type': types[path.extname(file)] || 'application/octet-stream' });
  fs.createReadStream(file).pipe(res);
});

(async () => {
  const { chromium } = loadPlaywright();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}/`;
  const browser = await chromium.launch({ headless: true, args: ['--mute-audio'] });
  let code = 1;
  try {
    const page = await browser.newPage({ viewport: { width: 980, height: 720 } });
    await page.goto(base);
    await page.waitForFunction(() => window.__result && window.__result.done, null, { timeout: 15000 });
    await page.waitForTimeout(500);
    const result = await page.evaluate(() => window.__result);
    fs.mkdirSync(out, { recursive: true });
    await page.screenshot({ path: path.join(out, 'wasm-check.png'), fullPage: true });
    console.log(`browser: ${await browser.version()} (headless Chromium via Playwright), page ${base}`);
    console.log(`native info hash ${infoHash}, ${pieces} pieces of ${pieceLen} bytes`);
    for (const r of result.rows || []) console.log(`${r.ok ? 'ok  ' : 'FAIL'} ${r.name}: expected ${r.expected}, wasm returned ${r.got}`);
    if (result.error) console.log('page error: ' + result.error);
    console.log(result.allMatch ? `all ${result.rows.length} checks match` : 'MISMATCH');
    code = result.allMatch ? 0 : 1;
  } finally {
    await browser.close();
    server.close();
    fs.rmSync(work, { recursive: true, force: true });
  }
  process.exit(code);
})().catch((e) => { console.error(e); process.exit(1); });
