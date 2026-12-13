#!/usr/bin/env node
'use strict';
/*
 * verify.js — checks index.html against the BIP-39 standard and its own invariants.
 *
 *   node verify.js              run every check
 *   node verify.js --calibrate  re-measure the strength read-out (slow, ~1 min)
 *
 * One file, no dependencies, no install step — the same rule the page follows.
 * Needs Node 22+ (for global WebSocket) and Google Chrome. Set CHROME to point
 * at a different binary.
 *
 * The page can already check itself: "Verify this page" runs nine published
 * BIP-39 vectors and hashes its own word list. This exists because a page
 * should not be the only judge of whether it is correct. Everything below is
 * worked out independently — the expected answers come from a separate BIP-39
 * implementation built on Node's crypto, not from the page.
 */

const { spawn } = require('child_process');
const fs = require('fs'), os = require('os'), path = require('path');
const http = require('http'), crypto = require('crypto');
const { pathToFileURL } = require('url');

const ROOT = __dirname;
const PAGE = path.join(ROOT, 'index.html');
// Planted in the /snapshot page below: the note naming a word of a seed, and a
// wallet's master fingerprint, exactly as File → Save Page As would write them
// into a copy saved mid-use. Neither may survive the page opening. The whole
// sentence is matched rather than the bare word, because every BIP-39 word —
// "midnight" included — is in the wordlist this file embeds.
const SNAP_WORD = 'midnight';
const SNAP_NOTE = `“${SNAP_WORD}” is word 12 — the completed seed is in the box at the top.`;
const SNAP_FP = '45618c53';
// panels 1 and 2 each show a fingerprint of their own, so each needs its own
// sentinel: one value would not tell you WHICH field failed to scrub
const SNAP_FP_MADE = '7c1d90ab';
const SNAP_FP_ROLL = '3ef05a64';
// The dice read-out is worked out from the rolls, so it is derived state and
// scrubs with the rest. The rolls themselves never reach a saved file — a
// textarea's value is not part of the document — but what they produced does.
// The sentence has to be one the page BUILDS rather than one it contains: the
// wording is assembled around ${period} at runtime, so this exact string is
// nowhere in the source. Planting a phrase that is in the source matches the
// script tag itself and the check can only ever fail. Asserted below, because
// that mistake is invisible once made.
const SNAP_ROLLQ = 'the same 7 rolls repeat over and over';
const WORDLIST_SHA256 = '2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda';
// Tripwire. assess() is tuned so genuine random draws almost never trip a
// warning while every hand-picking pattern is still caught; changing it without
// re-measuring both sides quietly wrecks it. If you changed it deliberately,
// run --calibrate, confirm the numbers, then update this.
const ASSESS_SHA256 = 'fe7d49ab746ea176';
const ASSESS_BYTES  = 2670;

let fails = 0, count = 0;
const chk = (name, ok, extra = '') => {
  count++; if (!ok) fails++;
  console.log(`${ok ? '  ok  ' : ' FAIL '} ${name}${extra ? '  — ' + extra : ''}`);
};

/* ---- chrome ---------------------------------------------------------- */
function findChrome() {
  const candidates = [process.env.CHROME,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
    '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  ].filter(Boolean);
  for (const c of candidates) { try { fs.accessSync(c, fs.constants.X_OK); return c } catch {} }
  return null;
}

async function launch(bin, port = 9333) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bip39-verify-'));
  const proc = spawn(bin, ['--headless=new', `--remote-debugging-port=${port}`,
    `--user-data-dir=${dir}`, '--no-first-run', '--no-default-browser-check',
    '--disable-gpu', '--disable-extensions', '--disable-background-networking',
    '--disable-component-update', '--disable-sync', '--no-pings',
    '--window-size=1280,900', 'about:blank'], { stdio: ['ignore', 'pipe', 'pipe'] });
  let err = ''; proc.stderr.on('data', d => err += d);
  // 30 s, not 10: on a cold CI runner Chrome can take longer than ten seconds
  // to open its debugging port, and since deploys are gated on this harness, a
  // slow start would block one for nothing. A Chrome that never starts still
  // fails, just later.
  for (let i = 0; i < 300; i++) {
    try {
      const v = await fetch(`http://127.0.0.1:${port}/json/version`).then(r => r.json());
      return { proc, dir, wsUrl: v.webSocketDebuggerUrl, version: v.Browser };
    } catch { await new Promise(r => setTimeout(r, 100)); }
  }
  proc.kill(); throw new Error('Chrome did not start.\n' + err);
}

function connect(wsUrl) {
  const ws = new WebSocket(wsUrl);
  let id = 0; const pending = new Map(), listeners = [];
  const ready = new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  ws.onmessage = ev => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) {
      const { res, rej } = pending.get(m.id); pending.delete(m.id);
      m.error ? rej(new Error(JSON.stringify(m.error))) : res(m.result);
    } else if (m.method) listeners.forEach(f => f(m));
  };
  const send = async (method, params = {}, sessionId) => {
    await ready; const mid = ++id;
    return new Promise((res, rej) => {
      pending.set(mid, { res, rej });
      ws.send(JSON.stringify({ id: mid, method, params, ...(sessionId ? { sessionId } : {}) }));
    });
  };
  return { send, on: f => listeners.push(f) };
}

async function openPage(browser, url) {
  const cdp = connect(browser.wsUrl);
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  const S = (m, p, sid) => cdp.send(m, p, sid || sessionId);
  const logs = [], requests = [], exceptions = [];
  const childSessions = new Set();
  cdp.on(m => {
    // a sandboxed or cross-origin frame runs in its own process, so it arrives
    // as a separate session rather than an execution context in this one
    if (m.method === 'Target.attachedToTarget' && m.params.targetInfo.type === 'iframe') {
      childSessions.add(m.params.sessionId);
      cdp.send('Runtime.enable', {}, m.params.sessionId).catch(() => {});
    }
    if (m.method === 'Target.detachedFromTarget') childSessions.delete(m.params.sessionId);
    if (m.sessionId !== sessionId) return;
    if (m.method === 'Runtime.consoleAPICalled') logs.push({ type: m.params.type });
    if (m.method === 'Runtime.exceptionThrown')
      exceptions.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text);
    if (m.method === 'Network.requestWillBeSent') requests.push(m.params.request.url);
  });
  await S('Runtime.enable'); await S('Network.enable'); await S('Page.enable');
  // A blocked script is reported by the BROWSER, not by the page, so it reaches
  // neither consoleAPICalled nor exceptionThrown: the page simply does less than
  // it should, quietly. Ask the document instead. Installing the listener through
  // the debugger is also the only way to run script on a page that pins its
  // scripts by hash, which is the point of the exercise.
  await S('Page.addScriptToEvaluateOnNewDocument', { source:
    "window.__csp=[];addEventListener('securitypolicyviolation',"
    + "e=>window.__csp.push(e.violatedDirective+' blocked '+(e.blockedURI||'inline')));" });
  await S('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: false, flatten: true });
  const goto = async u => {
    await S('Page.navigate', { url: u });
    for (let i = 0; i < 200; i++) {
      const r = await S('Runtime.evaluate', { expression: 'document.readyState', returnByValue: true });
      if (r.result.value === 'complete') break;
      await new Promise(r2 => setTimeout(r2, 50));
    }
  };
  await goto(url);
  return {
    logs, requests, exceptions, S, goto, childSessions,
    evalIn: async (expr, sid) => {
      const r = await S('Runtime.evaluate',
        { expression: `(async()=>{${expr}})()`, awaitPromise: true, returnByValue: true }, sid);
      if (r.exceptionDetails)
        throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
      return r.result.value;
    },
    evaluate: async expr => {
      const r = await S('Runtime.evaluate',
        { expression: `(async()=>{${expr}})()`, awaitPromise: true, returnByValue: true });
      if (r.exceptionDetails)
        throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
      return r.result.value;
    },
    setViewport: (width, height) => S('Emulation.setDeviceMetricsOverride',
      { width, height, deviceScaleFactor: 1, mobile: false }),
    close: () => cdp.send('Target.closeTarget', { targetId }),
  };
}

/* ---- an independent BIP-39, so the page is not its own judge ---------- */
const SRC = fs.readFileSync(PAGE, 'utf8');
const WORDS = SRC.match(/const WORDS = "([^"]+)"\.split\(" "\);/)[1].split(' ');
const IDX = new Map(WORDS.map((w, i) => [w, i]));
// The third carrier of a seed word, alongside the note and the fingerprint: the
// endings grid marks the chosen chip, and that chip IS a word of the seed. Built
// exactly as calculate() builds it, so the snapshot is what Save Page As would
// really have written. Matched as the whole element for the same reason the note
// is matched as a whole sentence — the bare word is in the embedded wordlist.
const SNAP_CHIP = `<div class="w sel"><span>${SNAP_WORD}</span>`
                + `<span class="i">${IDX.get(SNAP_WORD)}</span></div>`;

// bits -> entropy bytes -> sha256 -> compare the checksum the standard's way
// Dice vectors. One clean 100-roll sequence whose first 51 rolls are also
// clean, so the same string exercises both a 12- and a 24-word seed without
// tripping the page's own roll-quality check and turning these into tests of
// the warning instead of the maths.
const ROLLS100 = '6316122265665236562562146265354545666262333213561554411262152314163156124665425312164255413412222533';
const ROLLS51 = ROLLS100.slice(0, 51);

// Dice -> seed built on Node's crypto, independent of the page: hash the
// digits, take the leading bytes as entropy, append the checksum they imply.
function diceMnemonic(rolls, words) {
  const ent = crypto.createHash('sha256').update(rolls, 'utf8').digest().slice(0, words / 3 * 4);
  const eb = [...ent].map(b => b.toString(2).padStart(8, '0')).join('');
  const cs = [...crypto.createHash('sha256').update(ent).digest()]
    .map(b => b.toString(2).padStart(8, '0')).join('').slice(0, eb.length / 32);
  return (eb + cs).match(/.{11}/g).map(b => WORDS[parseInt(b, 2)]);
}

function validate(phrase) {
  const ws = phrase.trim().split(/\s+/), n = ws.length;
  if (![12, 15, 18, 21, 24].includes(n) || ws.some(w => !IDX.has(w))) return false;
  const bits = ws.map(w => IDX.get(w).toString(2).padStart(11, '0')).join('');
  const cs = n / 3, ent = bits.length - cs;
  const bytes = Buffer.from(bits.slice(0, ent).match(/.{8}/g).map(b => parseInt(b, 2)));
  const h = crypto.createHash('sha256').update(bytes).digest();
  return [...h].map(x => x.toString(2).padStart(8, '0')).join('').slice(0, cs) === bits.slice(ent);
}
// brute force: every word that produces a valid phrase
const brute = prefix => WORDS.filter(w => validate(prefix.join(' ') + ' ' + w));

/* ---- helpers injected into the page ---------------------------------- */
const HELPERS = `const $=id=>document.getElementById(id);
  const wait=async(f,ms=30000)=>{const t=Date.now();while(Date.now()-t<ms){if(f())return 1;
    await new Promise(r=>setTimeout(r,25))}return 0};`;

/* ---- checks ---------------------------------------------------------- */
function sourceChecks() {
  console.log('--- the file itself ---');
  chk('word list is 2048 words', WORDS.length === 2048);
  chk('word list is the official BIP-39 English list',
    crypto.createHash('sha256').update(WORDS.join('\n') + '\n').digest('hex') === WORDLIST_SHA256);
  // a sentinel that appears in the source matches the script tag, not the DOM
  chk('the snapshot sentinels cannot match the page\'s own source',
    !SRC.includes(SNAP_ROLLQ) && !SRC.includes(SNAP_NOTE) && !SRC.includes(SNAP_FP)
    && !SRC.includes(SNAP_CHIP) && !SRC.includes(SNAP_FP_MADE)
    && !SRC.includes(SNAP_FP_ROLL),
    'a planted value also occurs in index.html, so its scrub check proves nothing');
  chk('no Math.random() anywhere', (SRC.match(/Math\.random\s*\(/g) || []).length === 0);
  // Without autocomplete="off" Chrome writes a field's contents into the session
  // file in its profile, readonly or not. The two boxes that only ever show a
  // made seed lacked it until v1.8.7, and their seeds outlived the browser on
  // disk. profileCheck() below catches it happening; this catches the cause.
  const areas = [...SRC.matchAll(/<textarea\b[^>]*>/g)].map(m => m[0]);
  const saved = areas.filter(t => !/\sautocomplete="off"/.test(t));
  chk('every seed field opts out of the browser saving what it holds',
    areas.length === 4 && saved.length === 0,
    saved.length ? 'no autocomplete="off": ' + saved.join(' ') : `${areas.length} fields`);
  const csp = (SRC.match(/http-equiv="Content-Security-Policy"[\s\S]*?content="([^"]+)"/) || [])[1] || '';
  // The favicon needs img-src data:. That is inline, not a fetch. What must never
  // appear is a source that can reach the network — a scheme, a host, or a wildcard.
  // The pins are base64, which carries / and +, so they are lifted out before
  // looking for a scheme, a host or a wildcard. Testing the raw policy would fail
  // on the day a hash happened to contain two slashes in a row.
  const bareCsp = csp.replace(/'sha256-[A-Za-z0-9+/=]+'/g, '');
  const reachesNetwork = /https?:|\/\/|\*/.test(bareCsp);
  chk("CSP is default-src 'none' with no network source",
    /default-src 'none'/.test(csp) && !reachesNetwork,
    reachesNetwork ? 'CSP now permits a network origin: ' + csp : '');
  // Every inline script is named by the hash of its own text. Recomputed here
  // rather than read from scripts/update-csp-hashes.mjs: the harness judges the
  // page, not the tool that wrote it. A stale pin does not degrade the page, it
  // stops that block dead, so this must fail loudly.
  // The same rule as the pin script: a "<script>" inside an HTML comment is
  // not a block, and counting it would pin bytes the browser never runs.
  const htmlComments = [...SRC.matchAll(/<!--[\s\S]*?-->/g)].map(m => [m.index, m.index + m[0].length]);
  const inlineScripts = [...SRC.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)]
    .filter(m => !htmlComments.some(([a, b]) => m.index >= a && m.index < b));
  const pins = [...csp.matchAll(/'sha256-([A-Za-z0-9+/=]+)'/g)].map(m => m[1]);
  const want = inlineScripts.map(m =>
    crypto.createHash('sha256').update(m[2], 'utf8').digest('base64'));
  const pinsOk = inlineScripts.length > 0 && pins.length === inlineScripts.length
    && want.every((h, i) => pins[i] === h)
    && !/script-src[^;]*'unsafe-inline'/.test(csp);
  chk('every inline script is pinned by its own hash in the CSP', pinsOk,
    pinsOk ? `${inlineScripts.length} inline scripts, each pinned, no 'unsafe-inline'`
           : 'the pins no longer match the scripts — run node scripts/update-csp-hashes.mjs');
  // A hash covers a script BLOCK and nothing else. onclick="…" would need
  // 'unsafe-hashes' or 'unsafe-inline', which hands back what the pinning bought.
  const markupOnly = SRC.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
                        .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '')
                        .replace(/<!--[\s\S]*?-->/g, '');
  const handler = markupOnly.match(/<[a-zA-Z][^>]*?\s(on[a-z]+)\s*=/);
  chk('no inline event handler attribute in the markup', !handler,
    handler ? handler[1] + '= is back; a hash CSP does not cover it' : '');
  // README step 1 tells readers to STOP on a hash mismatch, so a stale sum here
  // is not untidiness, it is the page telling an honest reader a false thing.
  const sumsFile = path.join(ROOT, 'SHA256SUMS.txt');
  const sums = fs.existsSync(sumsFile) ? fs.readFileSync(sumsFile, 'utf8').trim() : '';
  const pageSum = crypto.createHash('sha256').update(fs.readFileSync(PAGE)).digest('hex');
  chk('SHA256SUMS.txt matches index.html', sums === pageSum + '  index.html',
    sums ? 'published ' + sums : 'SHA256SUMS.txt is missing');
  chk('CNAME and .nojekyll survive',
    fs.existsSync(path.join(ROOT, 'CNAME')) && fs.existsSync(path.join(ROOT, '.nojekyll')));
  chk('nothing is loaded from anywhere (no src=)',
    [...SRC.matchAll(/\bsrc\s*=\s*"([^"]+)"/g)].length === 0);
  // The logo is inlined into index.html for the no-network rule, with
  // BIP-39-logo.svg kept as the editable source. Two copies drift; this
  // compares what actually draws the mark, ignoring whitespace and wrapper.
  const logoFile = path.join(ROOT, 'BIP-39-logo.svg');
  if (fs.existsSync(logoFile)) {
    const shape = t => {
      const d = (t.match(/\sd=['"]([^'"]+)['"]/) || [])[1] || '';
      const stops = [...t.matchAll(/stop-color=['"]([^'"]+)['"]/g)].map(m => m[1]).join(',');
      const circle = (t.match(/<circle[^>]*r=['"]([\d.]+)['"]/) || [])[1] || '';
      return JSON.stringify({ d: d.replace(/\s+/g, ' ').trim(), stops, circle });
    };
    const source = shape(fs.readFileSync(logoFile, 'utf8'));
    // scope to the header mark: the favicon's encoded copy sits earlier in the file
    const headerSvg = (SRC.match(/<svg class="mark"[\s\S]*?<\/svg>/) || [''])[0];
    const inHeader = shape(headerSvg);
    // the mark exists three times now: source file, header <svg>, favicon data URI
    const icon = (SRC.match(/<link rel="icon" href="([^"]+)"/) || [])[1] || '';
    const inIcon = shape(decodeURIComponent(icon));
    chk('header logo still matches BIP-39-logo.svg', source === inHeader,
      source === inHeader ? '' : 're-inline the source into index.html');
    chk('favicon still matches BIP-39-logo.svg', source === inIcon,
      source === inIcon ? '' : 're-encode the source into the icon data URI');
  }
  // The fingerprint is written by hand in two places: the footer's markup and the
  // WORDLIST_SHA256 constant the built-in verification compares against. Editing
  // one and not the other would show a value different from the one being used.
  const brief = h => h ? h.slice(0, 8) + '\u2026' + h.slice(-8) : '(not found)';
  const shown = (SRC.match(/id="wlhash"[\s\S]*?>([0-9a-f]{64})<\/button>/) || [])[1];
  const constant = (SRC.match(/WORDLIST_SHA256 = "([0-9a-f]{64})"/) || [])[1];
  const realHash = crypto.createHash('sha256').update(WORDS.join('\n') + '\n').digest('hex');
  chk('the fingerprint shown, the one checked and the real one all agree',
    shown === constant && constant === realHash,
    (shown === constant && constant === realHash) ? ''
      : `footer shows ${brief(shown)}, the code checks ${brief(constant)}, the list hashes to ${brief(realHash)}`);
  const a = SRC.match(/function assess\(words\) \{[\s\S]*?\n\}\n/)[0];
  const h = crypto.createHash('sha256').update(a).digest('hex');
  chk('assess() unchanged (calibration still valid)',
    h.startsWith(ASSESS_SHA256) && a.length === ASSESS_BYTES,
    h.startsWith(ASSESS_SHA256) ? `${a.length} bytes`
      : `changed — run --calibrate, check both sides, then update ASSESS_SHA256 to ${h.slice(0, 16)} / ${a.length}`);
}

async function pageChecks(browser, fileUrl, httpUrl) {
  console.log('\n--- does it get the right answer? ---');
  for (const [label, url] of [['from a file', fileUrl], ['over http', httpUrl]]) {
    const p = await openPage(browser, url);
    // A page broken badly enough can fail to render its own verdict at all.
    // Report that, rather than throwing on the missing element.
    const st = await p.evaluate(`${HELPERS} $('test').click();
      await wait(()=>$('testsum')&&$('testsum').textContent.trim());
      const el=$('testsum');
      return el ? el.textContent.trim() : 'never finished — the page threw before reporting';`);
    chk(`its own verification reads 15 of 15, ${label}`, st === '✓ All 15 checks passed', st);
    const off = p.requests.filter(u => !u.startsWith(url.replace(/\/$/, '')) && !u.startsWith(url));
    chk(`nothing is fetched from anywhere, ${label}`, off.length === 0, off.join(','));
    chk(`no script errors, ${label}`, p.exceptions.length === 0, p.exceptions.join(' | '));
    const viol = await p.evaluate('return (window.__csp||[]).join(" | ")');
    chk(`the content policy blocks nothing the page needs, ${label}`, viol === '', viol);
    await p.close();
  }

  // The script in <head> is pinned like the other two, and its failure would be
  // the quietest of the three: someone who pinned dark gets a light page and a
  // white flash, with nothing else visibly wrong. Its other half, the frame
  // guard, is checked further down. Over http only — file:// localStorage is at
  // the browser's discretion, and the page shrugs that off by design.
  {
    const tp = await openPage(browser, httpUrl);
    const set = await tp.evaluate(`${HELPERS} $('theme').click();
      return {attr: document.documentElement.getAttribute('data-theme'),
              stored: localStorage.getItem('bip39-theme'),
              label: $('themetxt').textContent};`);
    await tp.close();
    const tp2 = await openPage(browser, httpUrl);   // a fresh load: the head script decides
    const back = await tp2.evaluate(`return {
      onLoad: document.documentElement.getAttribute('data-theme'),
      violations: (window.__csp||[]).join(' | ')};`);
    await tp2.evaluate("try{localStorage.removeItem('bip39-theme')}catch(e){}");
    await tp2.close();
    chk('the pinned head script runs: a dark choice survives a reload',
      set.attr === 'dark' && set.stored === 'dark' && back.onLoad === 'dark'
      && back.violations === '', JSON.stringify({ ...set, ...back }));
  }

  const p = await openPage(browser, fileUrl);
  const c = await p.evaluate(`
    const a11=await candidates(Array(11).fill('abandon'));
    const a23=await candidates(Array(23).fill('abandon'));
    return {a11,a23:a23.join(' ')};`);
  const ref11 = brute(Array(11).fill('abandon'));
  chk('abandon x11 matches an independent implementation, word for word',
    JSON.stringify(c.a11) === JSON.stringify(ref11), `${c.a11.length} vs ${ref11.length}`);
  chk('abandon x23 gives the published answer',
    c.a23 === brute(Array(23).fill('abandon')).join(' '), c.a23);

  // Panel 3's whole flow, at every prefix length: words in, endings out, then
  // let the page pick one. The prefixes come from Node, so the page is being
  // handed words it did not choose.
  const EXPECT = { 11: 128, 14: 64, 17: 32, 20: 16, 23: 8 };
  const PREFIXES = Object.keys(EXPECT).map(Number).map(n =>
    Array.from({ length: n }, () => WORDS[crypto.randomInt(2048)]).join(' '));
  const gen = await p.evaluate(`${HELPERS}
    const want=${JSON.stringify(EXPECT)}, out=[];
    $('finishpath').open = true;
    for (const pre of ${JSON.stringify(PREFIXES)}) {
      const n = pre.split(' ').length;
      $('clr').click(); await wait(()=>$('out').style.display==='none');
      $('in').value = pre; $('go').click();
      if(!await wait(()=>$('out').style.display==='block'
        && document.querySelectorAll('#grid .w').length===want[n]
        && $('st').textContent.startsWith('✓'))) return {err:'timed out at '+n+' words'};
      $('rand').click();
      if(!await wait(()=>$('in').value.trim().split(/\\s+/).length===n+1))
        return {err:'pick at random timed out at '+n};
      const full=$('in').value.trim().replace(/\\s+/g,' ');
      if(!full.startsWith(pre+' ')) return {err:'completed seed does not start with the words supplied'};
      out.push(full);
    } return {out};`);
  chk('panel 3: words in, the right number of endings out, and a pick completes them',
      !gen.err, gen.err || '');
  // hides the whole line including the highlighted last word, copy warns
  const manual = await p.evaluate(`${HELPERS}
    $('clr').click(); await wait(()=>$('out').style.display==='none');
    $('in').value='abandon '.repeat(11).trim(); $('go').click();
    if(!await wait(()=>$('out').style.display==='block'
      && document.querySelectorAll('#grid .w').length===128)) return {err:'grid timeout'};
    document.querySelector('#grid .w').click();
    if(!await wait(()=>$('in').value.trim().split(/\\s+/).length===12)) return {err:'completion timeout'};
    const r={ ctl: $('inctl').style.display!=='none',
              typedStaysVisible: !$('in').classList.contains('shield'),
              qrAvailable: $('inqr').style.display!=='none',
              noteBelow: /box at the top/.test($('randnote').textContent),
              warnNotYet: !/clipboard/i.test($('inhint').textContent) };
    $('peek').click(); r.hides = $('in').classList.contains('shield');
    document.querySelectorAll('#grid .w')[1].click();
    r.staysHidden = $('in').classList.contains('shield');
    $('peek').click(); r.showsAgain = !$('in').classList.contains('shield');
    $('incopy').click(); r.warnAfterCopy = /clipboard/i.test($('inhint').textContent);
    r.noLowerBox = !document.getElementById('full');
    return r;`);
  chk('panel 3: typed words stay visible, complete in place, with QR and note',
    !manual.err && manual.ctl && manual.typedStaysVisible && manual.qrAvailable
      && manual.noteBelow && manual.warnNotYet && manual.hides && manual.staysHidden
      && manual.showsAgain && manual.warnAfterCopy && manual.noLowerBox,
    manual.err || JSON.stringify(manual));
  // typing never lifts a blur already engaged: a hidden box edited by hand
  // stays hidden, so a passer-by cannot read what is being entered
  const shieldTyping = await p.evaluate(`${HELPERS}
    $('finishpath').open = true;
    $('clr').click(); await wait(()=>$('out').style.display==='none');
    const r={};
    // panel 3 takes words in, so its field is born visible; the eye hides it and
    // further typing must not lift that
    $('in').value='abandon ability'; $('in').dispatchEvent(new Event('input'));
    r.bornVisible = !$('in').classList.contains('shield');
    $('peek').click();
    r.hides = $('in').classList.contains('shield');
    $('in').value='abandon ability able'; $('in').dispatchEvent(new Event('input'));
    r.typingStaysHidden = $('in').classList.contains('shield')
      && $('inctl').style.display!=='none';
    // and once revealed, typing does not re-hide it
    $('peek').click();
    $('in').value='abandon ability able about'; $('in').dispatchEvent(new Event('input'));
    r.visibleStaysVisible = !$('in').classList.contains('shield');
    $('clr').click();
    // panels 1 and 3 only ever show a seed, so their fields are readonly: there
    // is no hand-editing a generated seed to reveal it, the case that used to
    // need guarding
    $('makepath').open = true;
    $('genlen').value='12'; $('genfull').click();
    if(!await wait(()=>$('gseed').classList.contains('shield'))) return {err:'panel 1 timeout'};
    r.madeBornHidden = $('gseed').classList.contains('shield');
    r.madeReadonly = $('gseed').readOnly && $('dseed').readOnly;
    $('gpeek').click(); r.madeEyeWorks = !$('gseed').classList.contains('shield');
    $('gclr').click();
    return r;`);
  // A hidden field used to draw its own letters under a soft smudge, and that
  // read straight back: a screenshot matched against all 2048 words, smudged the
  // same way, gave up 12 words of 12 and 24 of 24. Hidden now means identical
  // dots, spaces included, so a hidden seed and filler of the same length must
  // draw the same pixels, wrapping included. Shown, they must differ, or the
  // screenshot is not of the field at all and proves nothing.
  const shotOf = async id => {
    const b = await p.evaluate(`${HELPERS} $('${id}').scrollIntoView({block:'center'});
      await new Promise(z=>requestAnimationFrame(()=>requestAnimationFrame(z)));
      const r=$('${id}').getBoundingClientRect(); return {x:r.left+scrollX,y:r.top+scrollY,w:r.width}`);
    // inside the border (green for a valid seed) and clear of the controls and
    // the fingerprint, which differ between any two seeds
    return (await p.S('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true,
      clip: { x: Math.floor(b.x) + 2, y: Math.floor(b.y) + 2, width: Math.floor(b.w) - 140,
              height: 70, scale: 1 } })).data;
  };
  const dots = {};
  for (const [id, panel] of [['gseed', 'makepath'], ['dseed', 'dicepath'], ['in', 'finishpath'], ['rolls', 'dicepath']]) {
    const real = id === 'rolls' ? ROLLS100 : diceMnemonic(ROLLS100, 24).join(' ');
    const filler = (id === 'rolls' ? '1' : 'x').repeat(real.length);
    const show = async (v, hidden) => {
      await p.evaluate(`${HELPERS} $('${panel}').open = true; await new Promise(z=>setTimeout(z,80));
        const f=$('${id}'); f.blur(); f.value=${JSON.stringify(v)}; f.classList.toggle('shield', ${hidden});`);
      return shotOf(id);
    };
    dots[id] = { hiddenSame: (await show(real, true)) === (await show(filler, true)),
                 shownDiffer: (await show(real, false)) !== (await show(filler, false)) };
  }
  await p.evaluate(`${HELPERS} ['gclr','diceclr','clr'].forEach(b=>$(b).click());`);
  chk('a hidden field gives away how long it is and nothing more',
    Object.values(dots).every(d => d.hiddenSame && d.shownDiffer), JSON.stringify(dots));
  chk('typing never lifts an engaged blur, and made seeds cannot be typed into',
      !shieldTyping.err && shieldTyping.bornVisible && shieldTyping.hides && shieldTyping.typingStaysHidden
        && shieldTyping.visibleStaysVisible && shieldTyping.madeBornHidden && shieldTyping.madeReadonly && shieldTyping.madeEyeWorks,
    shieldTyping.err || JSON.stringify(shieldTyping));
  if (gen.out) {
    const bad = gen.out.filter(x => !validate(x));
    chk(`all ${gen.out.length} generated phrases are valid BIP-39 (checked independently)`,
      bad.length === 0, bad.slice(0, 2).join(' | '));
  }

  // Panel 1, driven exactly as a user would: pick a length, press Generate. The
  // seed lands in THAT panel's own field, blurred, with its own eye, copy and QR
  // beside it, and none of panel 3's endings furniture anywhere.
  const one = await p.evaluate(`${HELPERS}
    const out=[];
    $('makepath').open = true;
    for (const o of $('genlen').options) {
      $('gclr').click();
      $('genlen').value=o.value; $('genfull').click();
      if(!await wait(()=>$('gseed').classList.contains('shield')
        && $('gctl').style.display!=='none')) return {err:'timed out at '+o.value};
      await wait(()=>$('gfpv').textContent !== '\u2026');
      const rec={ want: +o.value, phrase: $('gseed').value.trim(),
                  blurred: $('gseed').classList.contains('shield'),
                  fp: $('gfpv').textContent, note: $('ghint').textContent,
                  endings: $('out').style.display,
                  chips: document.querySelectorAll('#grid .w').length };
      $('gpeek').click(); rec.unblurs = !$('gseed').classList.contains('shield');
      $('gpeek').click(); rec.reblurs = $('gseed').classList.contains('shield');
      $('gcopy').click(); rec.copyWarn = /clipboard/i.test($('ghint').textContent);
      out.push(rec);
    } return {out};`);
  chk('panel 1 puts a blurred seed in its own field at all five lengths', !one.err, one.err || '');
  if (one.out) {
    chk('every seed panel 1 makes is valid BIP-39 (checked independently)',
      one.out.every(x => validate(x.phrase)),
      one.out.filter(x => !validate(x.phrase)).map(x => x.phrase).slice(0, 1).join(''));
    chk('the length you choose is the length you get',
      one.out.every(x => x.phrase.split(/[ ]+/).length === x.want),
      JSON.stringify(one.out.map(x => [x.want, x.phrase.split(/[ ]+/).length])));
    chk('panel 1 shows a fingerprint and leaves no endings furniture',
      one.out.every(x => /^[0-9a-f]{8}$/.test(x.fp) && x.endings === 'none' && x.chips === 0),
      JSON.stringify(one.out.map(x => ({fp:x.fp, endings:x.endings, chips:x.chips}))));
    chk('blur, eye toggle and copy warning on a panel 1 seed',
      one.out.every(x => x.blurred && x.unblurs && x.reblurs && x.copyWarn),
      JSON.stringify(one.out[0]));
  }

  // ---------- SeedQR ----------
  // digits: the page's encoder must agree with an independent one, and the
  // canvas geometry proves Numeric mode — byte mode of 48 digits cannot fit
  // version 2, so a 264px canvas is only reachable encoded as the spec says.
  const sqDigits = ws => ws.map(w => String(IDX.get(w)).padStart(4, '0')).join('');
  const sq = await p.evaluate(`${HELPERS}
    const out = {};
    out.digitsKnown = seedqrDigits([...Array(11).fill('abandon'),'about']);
    out.digitsZoo = seedqrDigits([...Array(23).fill('zoo'),'vote']);
    // one shared modal, opened from whichever panel holds the seed
    $('makepath').open = true;
    $('gclr').click();
    $('genlen').value='12'; $('genfull').click();
    if(!await wait(()=>$('gseed').classList.contains('shield'))) return {err:'panel 1 timeout'};
    out.seed12 = $('gseed').value.trim();
    $('gqr').click();
    // Opening is async (it re-checks the checksum first), so for a moment
    // after the click the canvas is still the 1px wipe from the last close.
    if(!await wait(()=>$('qrcanvas').width>1)) return {err:'12-word QR never drew'};
    out.open12 = $('qrveil').style.display!=='none';
    out.blur12 = $('qrbox').classList.contains('shield');
    out.canvas12 = $('qrcanvas').width;
    $('qrpeek').click(); out.reveals = !$('qrbox').classList.contains('shield');
    $('qrclose').click();
    out.closed = $('qrveil').style.display==='none';
    out.wiped = $('qrcanvas').width===1;
    $('gqr').click();
    if(!await wait(()=>$('qrcanvas').width>1)) return {err:'QR never redrew'};
    out.reblurs = $('qrbox').classList.contains('shield');
    dispatchEvent(new KeyboardEvent('keydown',{key:'Escape'}));
    out.escCloses = $('qrveil').style.display==='none';
    $('gclr').click();
    $('genlen').value='24'; $('genfull').click();
    if(!await wait(()=>$('gseed').classList.contains('shield'))) return {err:'panel 1 24 timeout'};
    $('gqr').click();
    if(!await wait(()=>$('qrcanvas').width>1)) return {err:'24-word QR never drew'};
    out.canvas24 = $('qrcanvas').width; $('qrclose').click();
    // and from panel 3, where the seed is finished by choosing an ending
    $('gclr').click();
    $('finishpath').open = true;
    $('clr').click(); await wait(()=>$('out').style.display==='none');
    $('in').value='abandon '.repeat(11).trim(); $('go').click();
    await wait(()=>document.querySelectorAll('#grid .w').length===128);
    document.querySelector('#grid .w').click();
    await wait(()=>$('inqr').style.display!=='none');
    $('inqr').click();
    if(!await wait(()=>$('qrcanvas').width>1)) return {err:'panel 3 QR never drew'};
    out.manualOpen = $('qrveil').style.display!=='none';
    out.manualBlur = $('qrbox').classList.contains('shield');
    $('qrclose').click();
    return out;`);
  chk('SeedQR digits match an independent encoding', !sq.err
      && sq.digitsKnown === sqDigits([...Array(11).fill('abandon'), 'about'])
      && sq.digitsZoo === sqDigits([...Array(23).fill('zoo'), 'vote'])
      && sq.digitsKnown === '0'.repeat(44) + '0003',
    sq.err || `${String(sq.digitsKnown).slice(0, 12)}…`);
  chk('generated seed valid and its digits are 4 per word', !sq.err
      && validate(sq.seed12) && sqDigits(sq.seed12.split(' ')).length === 48);
  chk('QR is Numeric mode: version 2 at 12 words, version 3 at 24',
      !sq.err && sq.canvas12 === (25 + 8) * 8 && sq.canvas24 === (29 + 8) * 8,
      sq.err || `${sq.canvas12}px / ${sq.canvas24}px, expected 264 / 296`);
  chk('SeedQR modal: blurred open, reveal, wipe on close, re-blur, Esc, manual flow too',
      !sq.err && sq.open12 && sq.blur12 && sq.reveals && sq.closed && sq.wiped
      && sq.reblurs && sq.escCloses && sq.manualOpen && sq.manualBlur,
      sq.err || JSON.stringify(sq).slice(0, 160));

  // ---------- master fingerprint ----------
  // fully independent chain: Node's PBKDF2, HMAC, secp256k1 (via ECDH) and
  // RIPEMD-160 against the page's in-file implementations, plus the published
  // anchor for the all-zeros mnemonic.
  const nodeFp = mnemonic => {
    const seed = crypto.pbkdf2Sync(mnemonic, 'mnemonic', 2048, 64, 'sha512');
    const I = crypto.createHmac('sha512', 'Bitcoin seed').update(seed).digest();
    const e = crypto.createECDH('secp256k1'); e.setPrivateKey(I.slice(0, 32));
    const sha = crypto.createHash('sha256').update(e.getPublicKey(null, 'compressed')).digest();
    return crypto.createHash('ripemd160').update(sha).digest().slice(0, 4).toString('hex');
  };
  const fpr = await p.evaluate(`${HELPERS}
    const out = {};
    out.anchor = await masterFingerprint([...Array(11).fill('abandon'),'about']);
    // panel 1: the fingerprint for a seed the page just made
    $('makepath').open = true;
    $('gclr').click();
    $('genlen').value='12'; $('genfull').click();
    if(!await wait(()=>$('gseed').classList.contains('shield'))) return {err:'panel 1 timeout'};
    out.seed = $('gseed').value.trim();
    if(!await wait(()=>/^[0-9a-f]{8}$/.test($('gfpv').textContent), 8000))
      return {err:'panel 1 fingerprint never shown'};
    out.madeFp = $('gfpv').textContent;
    // the reserved right padding must clear the control strip in every field, or
    // a long first line runs underneath the icons. Measured panel by panel while
    // each one is still populated — closing a panel now empties it.
    const covers = (area, ctl) => {
      const a=area.getBoundingClientRect(), c=ctl.getBoundingClientRect();
      return parseFloat(getComputedStyle(area).paddingRight) >= (a.right - c.left) - 1;
    };
    out.padMake = covers($('gseed'), $('gctl'));
    // the modal agrees with the line in the field
    $('gqr').click();
    if(!await wait(()=>$('qrcanvas').width>1)) return {err:'QR never drew'};
    if(!await wait(()=>/^[0-9a-f]{8}$/.test($('qrfp').textContent), 8000))
      return {err:'modal fingerprint never shown'};
    out.modalAgrees = $('qrfp').textContent === out.madeFp;
    out.unblurred = !$('qrfp').closest('.qrbox');
    $('qrclose').click();
    out.cleared = $('qrfp').textContent==='…';
    // panel 3: choosing a different ending changes the phrase and refreshes its
    // own fingerprint, and hand-editing dismisses the line with the rest
    $('finishpath').open = true;
    $('clr').click(); await wait(()=>$('out').style.display==='none');
    $('in').value='abandon '.repeat(11).trim(); $('go').click();
    await wait(()=>document.querySelectorAll('#grid .w').length===128);
    document.querySelector('#grid .w').click();
    if(!await wait(()=>/^[0-9a-f]{8}$/.test($('infpv').textContent), 8000))
      return {err:'panel 3 fingerprint never shown'};
    out.seed2 = $('in').value.trim(); out.boxFp = $('infpv').textContent;
    const other=[...document.querySelectorAll('#grid .w')].find(w=>!w.classList.contains('sel'));
    other.click();
    if(!await wait(()=>/^[0-9a-f]{8}$/.test($('infpv').textContent)
        && $('infpv').textContent!==out.boxFp, 8000)) return {err:'fingerprint did not refresh'};
    out.seed3 = $('in').value.trim(); out.boxFp2 = $('infpv').textContent;
    $('in').dispatchEvent(new Event('input'));
    out.goneOnEdit = $('infp').style.display==='none';
    out.padFinish = covers($('in'), $('inctl'));
    // and the rolls box, whose eye rides in the same corner
    $('dicepath').open = true;
    await new Promise(z=>setTimeout(z,80));
    $('rolls').value = ${JSON.stringify(ROLLS51)};
    $('rolls').dispatchEvent(new Event('input'));
    out.padRoll = covers($('rolls'), $('rollctl'));
    out.padOk = out.padMake && out.padFinish && out.padRoll;
    out.padWhy = 'make '+out.padMake+', finish '+out.padFinish+', roll '+out.padRoll;
    return out;`);
  chk('master fingerprint anchor is 73c5da0a and Node agrees', !fpr.err
      && fpr.anchor === '73c5da0a' && nodeFp('abandon '.repeat(11) + 'about') === '73c5da0a',
    fpr.err || fpr.anchor);
  chk('fingerprint shown for a generated seed matches Node independently',
      !fpr.err && fpr.madeFp === nodeFp(fpr.seed),
      fpr.err || `page ${fpr.madeFp}, node ${!fpr.err && nodeFp(fpr.seed)}`);
  chk('text cannot run under the control icons', !fpr.err && fpr.padOk, fpr.err || fpr.padWhy);
  // Every panel now keeps its field directly under its own buttons, so pressing
  // one should need no scrolling at all: the result appears where the reader is
  // already looking. What used to need asserting (bring a distant box back into
  // view) is gone; what needs asserting now is that the page does NOT lurch.
  const creep = await p.evaluate(`${HELPERS}
    const settle = async () => { let y=-1;
      for(let i=0;i<40;i++){ await new Promise(r=>setTimeout(r,100));
        if(Math.abs(scrollY-y)<1) return scrollY; y=scrollY; } return scrollY; };
    const seen = el => { const r=$(el).getBoundingClientRect();
      return r.top < innerHeight && r.bottom > 0 };
    const out=[];
    for (const [panel, btn, field, clr] of
         [['makepath','genfull','gseed','gclr'], ['dicepath','dicego','dseed','diceclr']]) {
      $(panel).open = true;
      $(clr).click();
      if (panel === 'dicepath') {
        $('rolls').value = ${JSON.stringify(ROLLS51)};
        $('rolls').dispatchEvent(new Event('input'));
        if(!await wait(()=>!$('dicego').disabled)) return {err:'dice never armed'};
      }
      $(btn).scrollIntoView({ block:'center' });
      await new Promise(r=>setTimeout(r,250));
      const before = await settle();
      $(btn).click();
      if(!await wait(()=>$(field).classList.contains('shield'))) return {err:panel+' timeout'};
      const after = await settle();
      out.push({ panel, seen: seen(field), moved: Math.abs(after-before) });
    }
    return {out};`);
  chk('a panel fills its own field without the page lurching',
      !creep.err && creep.out.every(r => r.seen && r.moved < 3),
      creep.err || JSON.stringify(creep.out));

  // Panel 3's endings appear below its field, inside the same panel. Asking for
  // them must scroll to them, not throw the reader elsewhere on the page.
  const list = await p.evaluate(`${HELPERS}
    const settle = async () => { let y=-1;
      for(let i=0;i<40;i++){ await new Promise(r=>setTimeout(r,100));
        if(Math.abs(scrollY-y)<1) return scrollY; y=scrollY; } return scrollY; };
    $('finishpath').open = true;
    $('clr').click(); await wait(()=>$('out').style.display==='none');
    $('in').value = 'abandon '.repeat(11).trim();
    $('go').scrollIntoView({ block:'center' });
    await new Promise(r=>setTimeout(r,250));
    const before = await settle();
    $('go').click();
    if(!await wait(()=>$('out').style.display==='block')) return {err:'no endings'};
    const after = await settle();
    const r = $('out').getBoundingClientRect();
    return { before: Math.round(before), after: Math.round(after),
             toTop: after < 50, endingsSeen: r.top < innerHeight && r.bottom > 0 };`);
  chk('asking for endings scrolls to them, never back to the top of the page',
      !list.err && !list.toTop && list.endingsSeen,
      list.err || JSON.stringify(list));
  chk('in-box fingerprint refreshes on re-choosing and the modal agrees',
      !fpr.err && fpr.boxFp2 === nodeFp(fpr.seed3) && fpr.modalAgrees && fpr.goneOnEdit,
      fpr.err || `box ${fpr.boxFp2}, node ${!fpr.err && nodeFp(fpr.seed3)}, modal agrees ${fpr.modalAgrees}`);
  chk('fingerprint sits outside the blur and clears on close',
      !fpr.err && fpr.unblurred && fpr.cleared, fpr.err || JSON.stringify(fpr).slice(0, 100));

  console.log('\n--- how it looks ---');
  const links = await p.evaluate(
    `document.querySelectorAll('.warn details').forEach(d=>d.open=true);
     await new Promise(r=>setTimeout(r,120));
     return [...document.querySelectorAll('a')].map(a=>({href:a.href,target:a.target,rel:a.rel,w:a.getBoundingClientRect().width}));`);
  // Outbound links must open in a new tab and give the destination nothing.
  // The in-page jump link is a different animal: it stays on the page, so it
  // wants no target and needs no rel.
  const outbound = links.filter(l => /^https:/.test(l.href));
  const inpage = links.filter(l => !/^https:/.test(l.href));
  const RELEASES = 'https://github.com/seQRets/My-Seed-Phrase/releases/latest';
  // The footer's Download button and step 1's link are the same asset on
  // purpose, so both are pinned: if one is edited the other must move with it.
  const dl = outbound.filter(l => l.href === RELEASES + '/download/myseedphrase.html');
  chk('every outbound link is safe, and both download links hand over the file',
    outbound.length === 6 && dl.length === 2 &&
    // step 1 sends people to the README for the commands that check the hash
    outbound.some(l => l.href === 'https://github.com/seQRets/My-Seed-Phrase#step-1--download-the-file-while-still-online') &&
    outbound.some(l => l.href === 'https://github.com/seQRets/My-Seed-Phrase') &&
    outbound.some(l => l.href === 'https://coinos.io/seQRets/receive') &&
    outbound.some(l => l.href === 'https://mypassphrase.app/') &&
    // the download must point at the asset itself, not a page to go hunting on
    outbound.every(l => l.target === '_blank' && /noopener/.test(l.rel) && /noreferrer/.test(l.rel) && l.w > 40) &&
    // The jump link went with v1.7.15: it pointed down at a seed box that is now
    // the first thing under the guide, so it scrolled almost nowhere. Nothing
    // in-page should link anywhere any more.
    inpage.length === 0,
    `${outbound.length} outbound (${dl.length} download), ${inpage.length} in-page`);

  await p.evaluate(`${HELPERS} $('in').value='abandon '.repeat(11).trim(); $('go').click();
    await wait(()=>$('out').style.display==='block'&&document.querySelectorAll('#grid .w').length===128);
    $('test').click(); await wait(()=>$('testsum')&&$('testsum').textContent.trim());
    document.querySelectorAll('#testbody details').forEach(d=>d.open=true); return 1;`);
  // 320 is the narrowest phone, 390 the common one, 1440 a desktop. The four
  // widths between them never once failed alone — they only ever repeated what
  // these three already said, at seven times the runtime.
  for (const w of [320, 390, 1440]) {
    await p.setViewport(w, 900);
    const m = await p.evaluate(`
      const de=document.documentElement, vw=de.clientWidth, bad=[];
      document.querySelectorAll('body *').forEach(el=>{const r=el.getBoundingClientRect();
        if(!r.width&&!r.height)return;
        if(r.right>vw+1||r.left<-1){let q=el.parentElement,sc=false;
          while(q&&q!==document.body){const o=getComputedStyle(q).overflowX;
            if(o==='auto'||o==='scroll'){sc=true;break}q=q.parentElement}
          if(!sc)bad.push(el.tagName+'.'+String(el.className).slice(0,24))}});
      const chips=[...document.querySelectorAll('#grid .w')];
      return {vw,sw:de.scrollWidth,over:bad.length,bad:bad.slice(0,3),
        cols:new Set(chips.map(c=>Math.round(c.getBoundingClientRect().left))).size,
        narrowest:Math.min(...chips.map(c=>Math.round(c.getBoundingClientRect().width))),
        wrapped:chips.filter(c=>c.getBoundingClientRect().height>44).length};`);
    // 132px is what a chip needs for the longest word plus the highest index
    chk(`${String(w).padStart(4)}px — no sideways scroll, ${m.cols} column(s), words fit on one line`,
      m.sw <= m.vw && m.over === 0 && m.narrowest >= 132 && m.wrapped === 0,
      `scrollWidth ${m.sw} of ${m.vw}, narrowest chip ${m.narrowest}px, ${m.wrapped} wrapped ${m.bad.join(',')}`);
  }
  await p.setViewport(1280, 900);
  const order = await p.evaluate(`
    const chips=[...document.querySelectorAll('#grid .w')].map(e=>e.firstChild.textContent);
    return { display:getComputedStyle(document.getElementById('grid')).display,
             sorted:JSON.stringify(chips)===JSON.stringify([...chips].sort((a,b)=>IDX.get(a)-IDX.get(b))) };`);
  chk('candidates read top-to-bottom (columns, not a grid)',
    order.sorted && order.display === 'block', JSON.stringify(order));
  chk('no console errors', p.logs.filter(l => /error/i.test(l.type)).length === 0);
  await p.close();
}

/* ---- calibration ------------------------------------------------------ */
// Four things the page does to keep a phrase from outliving the moment it is
// on screen. None of them is visible in the ordinary flow, so none of them is
// covered above, and all four are the kind of thing a later edit removes
// without noticing.
async function guardChecks(browser, base) {
  console.log('\n--- keeping the phrase from outliving the moment ---');
  const p = await openPage(browser, base + '/index.html');
  // a real download would block a headless run
  await p.S('Page.setDownloadBehavior', { behavior: 'deny' }).catch(() => {});

  let r = await p.evaluate(`${HELPERS} return {
    framed: document.documentElement.hasAttribute('data-framed'),
    mainShown: getComputedStyle(document.querySelector('main')).display !== 'none',
    warnHidden: getComputedStyle($('framed')).display === 'none'};`);
  chk('the frame guard leaves the real page alone',
      !r.framed && r.mainShown && r.warnHidden, JSON.stringify(r));

  // Opening a path unfolds a tall body. Without a scroll the buttons stay put
  // Opening a panel must not move the page: each panel's controls and its own
  // field are together inside it, so an unfolding body grows downwards and moves
  // nothing the reader was looking at. The accordion also has to fold the other
  // two away, or an open panel gets jostled by a sibling's controls.
  await p.setViewport(1280, 1000);
  r = await p.evaluate(`${HELPERS}
    const own = {makepath:'gseed', dicepath:'dseed', finishpath:'in'};
    const out=[];
    for (const el of [...document.querySelectorAll('#routes .path')]) {
      scrollTo(0,0);
      await new Promise(z=>setTimeout(z,400));
      const before=Math.round(scrollY);
      el.querySelector('summary').click();
      await new Promise(z=>setTimeout(z,1200));
      out.push({ id: el.id,
        moved: Math.round(scrollY)!==before,
        ownFieldInside: el.contains($(own[el.id])),
        othersFolded: [...document.querySelectorAll('#routes .path')]
          .filter(o => o!==el).every(o => !o.open) });
    }
    return out;`);
  chk('opening a panel moves nothing, folds the others, and brings its own field',
      Array.isArray(r) && r.length === 3
      && r.every(x => !x.moved && x.ownFieldInside && x.othersFolded),
      JSON.stringify(r));
  await p.setViewport(1280, 900);

  await p.goto(base + '/framer');
  await new Promise(z => setTimeout(z, 700));
  r = await p.evaluate(`${HELPERS} const d=$('f').contentDocument;
    await wait(()=>d.getElementById('framed'));
    const g=d.getElementById('framed');
    return {framed:d.documentElement.hasAttribute('data-framed'),
      toolHidden:getComputedStyle(d.querySelector('main')).display==='none',
      warnShown:getComputedStyle(g).display!=='none',
      saysAddress:g.textContent.indexOf('myseedphrase.app')>-1,
      anchors:g.querySelectorAll('a').length};`);
  chk('framed by another site: the tool is withheld, the address given as text',
      r.framed && r.toolHidden && r.warnShown && r.saysAddress && r.anchors === 0,
      JSON.stringify(r));

  await p.goto(base + '/framer?sandbox');
  await new Promise(z => setTimeout(z, 1200));
  let sb = null;
  for (const sid of [...p.childSessions]) {
    try {
      const probe = await p.evalIn(`return {isFrame:window.top!==window.self,
        hasGuard:!!document.getElementById('framed')};`, sid);
      if (!probe || !probe.isFrame || !probe.hasGuard) continue;
      sb = await p.evalIn(`return {
        framed:document.documentElement.hasAttribute('data-framed'),
        toolHidden:getComputedStyle(document.querySelector('main')).display==='none',
        warnShown:getComputedStyle(document.getElementById('framed')).display!=='none'};`, sid);
      break;
    } catch (e) { /* that session is gone or not ours */ }
  }
  chk('a sandboxed frame cannot dodge the guard either',
      !!sb && sb.framed && sb.toolHidden && sb.warnShown,
      sb ? JSON.stringify(sb) : 'no sandboxed frame session found');

  // Hiding is presentation, and a later edit to one selector could undo it
  // silently. Defeat the CSS the way such an edit would — put the tool back on
  // screen — and the entry points must still refuse to do anything.
  await p.goto(base + '/framer');
  await new Promise(z => setTimeout(z, 700));
  r = await p.evaluate(`${HELPERS}
    const d=$('f').contentDocument;
    await wait(()=>d.getElementById('genfull'));
    const st=d.createElement('style');
    st.textContent='html[data-framed] main{display:block !important}'
                  +'html[data-framed] #framed{display:none !important}';
    d.head.appendChild(st);
    const cssDefeated=getComputedStyle(d.querySelector('main')).display!=='none';
    // neither generator may put anything in the box
    // no panel may put anything in its own field
    d.getElementById('genlen').value='12';
    d.getElementById('genfull').click();
    d.getElementById('dicego').click();
    await new Promise(z=>setTimeout(z,500));
    const madeAfter=d.getElementById('gseed').value;
    const diceAfter=d.getElementById('dseed').value;
    // nor may words typed by hand produce any endings
    d.getElementById('in').value='abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon';
    d.getElementById('go').click();
    d.getElementById('rand').click();
    await new Promise(z=>setTimeout(z,700));
    return {cssDefeated, stillFramed:d.documentElement.hasAttribute('data-framed'),
      boxAfterGenerate: madeAfter + diceAfter,
      wordsAfterCalculate:d.getElementById('in').value.split(/[ ]+/).filter(Boolean).length,
      chips:d.querySelectorAll('#grid .w').length,
      qrOpen:d.getElementById('qrveil').style.display==='flex'};`);
  chk('the guard is structural: with its CSS defeated, a framed tool still refuses',
      r.cssDefeated && r.stillFramed && r.boxAfterGenerate === ''
      && r.chips === 0 && r.wordsAfterCalculate === 11 && !r.qrOpen,
      JSON.stringify(r));

  await p.goto(base + '/index.html');
  // Only one panel holds anything at a time now, so this runs twice: the back
  // button has to re-blur a made seed and wipe the QR with it, then a rolled seed
  // and the rolls behind it. Coming back erases nothing — only closing does.
  r = await p.evaluate(`${HELPERS}
    $('makepath').open = true;
    $('genlen').value='12'; $('genfull').click();
    if(!await wait(()=>$('gseed').value)) return {err:'panel 1 timeout'};
    $('gpeek').click();
    const revealed = !$('gseed').classList.contains('shield');
    const made = $('gseed').value;
    $('gqr').click();
    if(!await wait(()=>$('qrcanvas').width>1)) return {err:'QR never drew'};
    dispatchEvent(new PageTransitionEvent('pageshow',{persisted:true}));
    await wait(()=>$('gseed').classList.contains('shield'));
    return {revealed,
      reblurred: $('gseed').classList.contains('shield'),
      seedKept: $('gseed').value===made,
      qrClosed:$('qrveil').style.display==='none',
      canvasWiped:$('qrcanvas').width===1};`);
  chk('coming back re-blurs a made seed and wipes the QR, without erasing it', !r.err
      && r.revealed && r.reblurred && r.seedKept && r.qrClosed && r.canvasWiped,
      r.err || JSON.stringify(r));

  await p.goto(base + '/index.html');
  r = await p.evaluate(`${HELPERS}
    $('dicepath').open = true;
    $('rolls').value = ${JSON.stringify(ROLLS51)};
    $('rolls').dispatchEvent(new Event('input'));
    if(!await wait(()=>!$('dicego').disabled)) return {err:'dice never armed'};
    $('dicego').click();
    if(!await wait(()=>$('dseed').value)) return {err:'panel 2 timeout'};
    $('dpeek').click(); setDicePeek(false);
    const revealed = !$('dseed').classList.contains('shield')
                  && !$('rolls').classList.contains('shield');
    const rolled = $('dseed').value, rollstr = $('rolls').value;
    dispatchEvent(new PageTransitionEvent('pageshow',{persisted:true}));
    await wait(()=>$('dseed').classList.contains('shield'));
    return {revealed,
      reblurred: $('dseed').classList.contains('shield')
              && $('rolls').classList.contains('shield'),
      kept: $('dseed').value===rolled && $('rolls').value===rollstr};`);
  chk('coming back re-blurs a rolled seed and the rolls behind it, without erasing',
      !r.err && r.revealed && r.reblurred && r.kept, r.err || JSON.stringify(r));


  await p.goto(base + '/index.html');
  // Folding a panel away empties it. A blurred seed left in a closed panel is
  // still a seed on screen for whoever opens that tab next, so closing runs the
  // panel's own Clear: the field, the rolls, and everything derived from them.
  r = await p.evaluate(`${HELPERS}
    const tick = () => new Promise(z=>setTimeout(z,80));
    const shut = id => { $(id).querySelector('summary').click(); return tick() };
    $('makepath').open = true; await tick();
    $('genlen').value='12'; $('genfull').click();
    if(!await wait(()=>$('gseed').value)) return {err:'panel 1 timeout'};
    $('gpeek').click();                            // reveal it, as a reader would
    if($('gseed').classList.contains('shield')) return {err:'panel 1 never revealed'};
    await shut('makepath');                        // press its own tab button
    const madeGone = $('gseed').value === '' && $('gctl').style.display === 'none'
                  && $('gfp').style.display === 'none' && !$('gwrap').classList.contains('on');
    // and still empty when the panel comes back, not merely covered
    $('makepath').open = true; await tick();
    const stillGone = $('gseed').value === '';

    $('dicepath').open = true; await tick();
    $('rolls').value = ${JSON.stringify(ROLLS51)};
    $('rolls').dispatchEvent(new Event('input'));
    if(!await wait(()=>!$('dicego').disabled)) return {err:'dice never armed'};
    $('dicego').click();
    if(!await wait(()=>$('dseed').value)) return {err:'panel 2 timeout'};
    await shut('dicepath');
    // the rolls are the seed one step earlier, so they go too
    const rollGone = $('dseed').value === '' && $('rolls').value === ''
                  && $('dicecount').textContent.startsWith('0 ')
                  && $('dicequal').textContent === '' && $('dicego').disabled;

    $('finishpath').open = true; await tick();
    $('in').value = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon';
    $('go').click();
    if(!await wait(()=>$('grid').children.length > 0)) return {err:'panel 3 never listed'};
    await shut('finishpath');
    const typedGone = $('in').value === '' && $('grid').children.length === 0
                   && $('out').style.display === 'none' && $('st').textContent === '';

    // opening one panel wipes whichever was open before it
    $('makepath').open = true; await tick();
    $('genlen').value='12'; $('genfull').click();
    if(!await wait(()=>$('gseed').value)) return {err:'panel 1 timeout (2)'};
    $('dicepath').open = true; await tick();
    const wipedBySwitch = $('gseed').value === '' && !$('makepath').open;
    return {madeGone, stillGone, rollGone, typedGone, wipedBySwitch};`);
  chk('closing a panel empties it, and opening another wipes the one it replaces',
      !r.err && r.madeGone && r.stillGone && r.rollGone && r.typedGone && r.wipedBySwitch,
      r.err || JSON.stringify(r));

  await p.goto(base + '/index.html');
  // typed words live in panel 3; this is its field, not a made seed
  r = await p.evaluate(`${HELPERS} $('finishpath').open=true; $('clr').click();
    $('in').value='abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon';
    dispatchEvent(new PageTransitionEvent('pageshow',{persisted:true}));
    // read the verdict here, before the box is cleared for the next case
    const kept=$('in').value.trim().split(/[ ]+/).length===11;
    const blurred=$('in').classList.contains('shield');
    $('clr').click();
    dispatchEvent(new PageTransitionEvent('pageshow',{persisted:true}));
    return {kept, blurred,
      emptyLeftAlone:$('in').value==='' && !$('in').classList.contains('shield')};`);
  chk('a half-typed phrase is blurred on return, never erased',
      r.kept && r.blurred && r.emptyLeftAlone, JSON.stringify(r));

  r = await p.evaluate(`${HELPERS} $('clr').click();
    $('makepath').open=true; $('genlen').value='12'; $('genfull').click();
    if(!await wait(()=>$('gseed').classList.contains('shield'))) return {err:'panel 1 timeout'};
    $('gqr').click(); $('qrclose').click();          // close mid-open
    await new Promise(z=>setTimeout(z,900));
    const afterClose={veil:$('qrveil').style.display, canvas:$('qrcanvas').width};
    $('gqr').click();
    dispatchEvent(new KeyboardEvent('keydown',{key:'Escape'}));   // escape mid-open
    await new Promise(z=>setTimeout(z,900));
    const afterEsc={veil:$('qrveil').style.display, canvas:$('qrcanvas').width};
    $('gqr').click();
    const drew=await wait(()=>$('qrcanvas').width>1);
    return {afterClose, afterEsc, stillWorks:!!drew && $('qrcanvas').width===264};`);
  chk('closing mid-open stays closed, and the QR still opens afterwards', !r.err
      && r.afterClose.veil === 'none' && r.afterClose.canvas === 1
      && r.afterEsc.veil === 'none' && r.afterEsc.canvas === 1 && r.stillWorks,
      r.err || JSON.stringify(r));

  r = await p.evaluate(`${HELPERS}
    const before=$('qrdlhint').style.display;
    const dim=getComputedStyle($('qrdlhint')).color;
    $('qrdl').click();                                  // first press: warn only
    if(!await wait(()=>$('qrdlhint').style.display==='block', 4000))
      return {err:'no warning on the first press'};
    const warn={msg:$('qrdlmsg').textContent, red:getComputedStyle($('qrdlhint')).color,
      isWarnClass:$('qrdlhint').classList.contains('dlwarn'),
      askedToConfirm:$('qrdlgo').style.display!=='none'};
    $('qrdlgo').click();                                // second press: write it
    if(!await wait(()=>/Saved as/.test($('qrdlmsg').textContent), 4000))
      return {err:'the confirm press never saved'};
    const saved={msg:$('qrdlmsg').textContent, buttonGone:$('qrdlgo').style.display==='none'};
    $('qrclose').click();
    return {before, dim, warn, saved,
      clearedOnClose:$('qrdlhint').style.display==='none'
        && !$('qrdlhint').classList.contains('dlwarn') && $('qrdlmsg').textContent===''};`);
  chk('saving warns in red first, and writes nothing on that press', !r.err
      && r.before === 'none' && r.warn.isWarnClass && r.warn.red !== r.dim
      && r.warn.askedToConfirm && !/Saved as/.test(r.warn.msg)
      && /seedqr\.png/.test(r.warn.msg) && /is the seed/.test(r.warn.msg)
      && /iCloud|OneDrive/.test(r.warn.msg),
      r.err || `${r.warn && r.warn.red} vs dim ${r.dim}`);
  chk('only the second, deliberate press writes the file — and closing forgets it',
      !r.err && r.saved.buttonGone && /seedqr\.png/.test(r.saved.msg)
      && r.clearedOnClose, r.err || JSON.stringify(r.saved));

  // A real scare: a phone camera shows a SeedQR's 48 digits and reports no
  // words, which reads exactly like a broken export. The panel has to say so
  // before someone concludes the tool lost their seed.
  r = await p.evaluate(`${HELPERS}
    const d=document.querySelector('.qrcard details');
    // NB: this string is a template literal, so a lone backslash is eaten -
    // /\s+/ here would strip the letter s. Double it.
    const t=d ? d.textContent.replace(/\\s+/g,' ') : '';
    return {found:!!d, numbers:/numbers/i.test(t), digits:/digits/i.test(t),
      count48:/48/.test(t), areYourWords:/are your words/i.test(t)};`);
  chk('the panel warns that a phone shows numbers, and that they are the words',
      r.found && r.numbers && r.digits && r.count48 && r.areYourWords,
      JSON.stringify(r));

  // The card grows when the warning shows and the disclosure opens. A centred
  // flex item taller than its parent has its top clipped with no way to reach
  // it, which would put the close button off a phone screen.
  await p.setViewport(375, 667);
  r = await p.evaluate(`${HELPERS}
    $('clr').click();
    $('makepath').open=true; $('genlen').value='12'; $('genfull').click();
    if(!await wait(()=>$('gseed').classList.contains('shield'))) return {err:'panel 1 timeout'};
    $('gqr').click();
    if(!await wait(()=>$('qrcanvas').width>1)) return {err:'QR never drew'};
    $('qrdl').click();
    document.querySelector('.qrcard details').open = true;
    await new Promise(z=>setTimeout(z,250));
    const veil=$('qrveil'), card=document.querySelector('.qrcard');
    const head=document.querySelector('.qrhead').getBoundingClientRect();
    return {tall: card.getBoundingClientRect().height > innerHeight,
      headOnScreen: head.top >= 0,
      closeReachable: $('qrclose').getBoundingClientRect().top >= 0,
      scrollable: veil.scrollHeight > veil.clientHeight};`);
  chk('a card taller than a phone screen can still be scrolled to its close button',
      !r.err && r.tall && r.headOnScreen && r.closeReachable && r.scrollable,
      r.err || JSON.stringify(r));
  await p.setViewport(1280, 900);

  // File → Save Page As serializes the live DOM — the shield class and the
  // visible controls — but not the seed, so a snapshot saved mid-use used to
  // wake up smudging its own placeholder text beside an empty box. The page
  // must heal that state the moment it opens.
  await p.goto(base + '/snapshot');
  r = await p.evaluate(`${HELPERS}
    if(!await wait(()=>document.readyState==='complete')) return {err:'load timeout'};
    const doc = document.documentElement.outerHTML;
    return { healed: !$('in').classList.contains('shield'),
      wrapCleared: !$('inwrap').classList.contains('on'),
      controlsHidden: $('inctl').style.display==='none',
      placeholderCrisp: getComputedStyle($('in'),'::placeholder').textShadow==='none',
      // the derived furniture must be gone from view...
      endingsHidden: $('out').style.display==='none',
      gridEmpty: document.querySelectorAll('#grid .w').length===0,
      statusEmpty: $('st').textContent==='',
      noteEmpty: $('randnote').textContent==='',
      meterHidden: $('meter').style.display==='none',
      // ...and all three secrets must be gone from the FILE, not merely hidden:
      // the note naming the ending, the marked chip that IS that ending, and
      // the fingerprint
      wordScrubbed: !doc.includes(${JSON.stringify(SNAP_NOTE)}),
      chipScrubbed: !doc.includes(${JSON.stringify(SNAP_CHIP)}),
      rollqScrubbed: !doc.includes(${JSON.stringify(SNAP_ROLLQ)}),
      rollCountScrubbed: !/id="dicecount"[^>]*>73 of 100/.test(doc),
      fpScrubbed: !doc.includes(${JSON.stringify(SNAP_FP)}),
      madeFpScrubbed: !doc.includes(${JSON.stringify(SNAP_FP_MADE)}),
      rollFpScrubbed: !doc.includes(${JSON.stringify(SNAP_FP_ROLL)}) };`);
  chk('a copy saved mid-use heals its snapshot state on open', !r.err
      && r.healed && r.wrapCleared && r.controlsHidden && r.placeholderCrisp
      && r.endingsHidden && r.gridEmpty && r.statusEmpty && r.noteEmpty
      && r.meterHidden && r.rollCountScrubbed,
      r.err || JSON.stringify(r));
  chk('a saved copy sheds its seed word, fingerprint and dice read-out when opened',
      !r.err && r.wordScrubbed && r.chipScrubbed && r.fpScrubbed && r.rollqScrubbed
      && r.madeFpScrubbed && r.rollFpScrubbed,
      r.err || `left behind: ${Object.entries({note:!r.wordScrubbed, chip:!r.chipScrubbed,
        'panel 3 fp':!r.fpScrubbed, 'panel 1 fp':!r.madeFpScrubbed,
        'panel 2 fp':!r.rollFpScrubbed, 'dice read-out':!r.rollqScrubbed})
        .filter(([,v])=>v).map(([k])=>k).join(', ') || 'nothing'}`);

  await p.close();
}

async function diceChecks(browser, base) {
  console.log('\n--- rolling your own randomness ---');
  const p = await openPage(browser, base + '/index.html');
  const want12 = diceMnemonic(ROLLS51, 12).join(' ');
  const want24 = diceMnemonic(ROLLS100, 24).join(' ');
  let r;

  // 1. the maths, against an implementation that shares no code with the page
  r = await p.evaluate(`${HELPERS}
    const g = async (rolls, target) => {
      $('dicepath').open = true;
      $('rolls').value = ''; $('rolls').dispatchEvent(new Event('input'));
      [...document.querySelectorAll('#dicesizes .size')]
        .find(b => +b.dataset.w === target).click();
      $('rolls').value = rolls; $('rolls').dispatchEvent(new Event('input'));
      if (!await wait(() => !$('dicego').disabled)) return { err: 'button never enabled' };
      $('dicego').click();
      if (!await wait(() => $('dseed').value.trim().split(/[ ]+/).length === target)) return { err: 'no seed' };
      return { seed: $('dseed').value.trim(), label: $('dicego').textContent };
    };
    const a = await g(${JSON.stringify(ROLLS51)}, 12);
    const b = await g(${JSON.stringify(ROLLS100)}, 24);
    return { a, b };`);
  chk('dice make the seed an independent implementation makes, at 12 and 24 words',
      !r.a.err && !r.b.err && r.a.seed === want12 && r.b.seed === want24,
      r.a.err || r.b.err || `12w ${r.a.seed === want12}, 24w ${r.b.seed === want24}`);

  // 2. rolls you have not made cannot buy a longer seed
  r = await p.evaluate(`${HELPERS}
    $('dicepath').open = true;
    [...document.querySelectorAll('#dicesizes .size')].find(b => b.dataset.w === '24').click();
    const at = n => { $('rolls').value = ${JSON.stringify(ROLLS100)}.slice(0, n);
      $('rolls').dispatchEvent(new Event('input'));
      return { label: $('dicego').textContent, off: $('dicego').disabled,
               ready: [...document.querySelectorAll('#dicesizes .size.ready')].map(b => b.dataset.w) } };
    const sizes = { r49: at(49), r51: at(51), r75: at(75), r100: at(100) };
    // and the press must honour the label: 51 rolls with 24 words asked for
    // still makes 12, or the gate is only cosmetic
    // clear first: an earlier check leaves a 24-word seed in the box, and
    // waiting for "more than one word" would read that instead of this press
    $('diceclr').click();
    at(51);
    $('dicego').click();
    await wait(() => $('dseed').value.trim().split(/[ ]+/).filter(Boolean).length >= 12);
    sizes.madeAt51 = $('dseed').value.trim().split(/[ ]+/).filter(Boolean).length;
    return sizes;`);
  chk('the rolls you have decide the sizes offered, never the size you asked for',
      r.r49.off && r.r49.ready.length === 0
      && !r.r51.off && r.r51.label === 'Make a 12-word seed' && r.r51.ready.join() === '12'
      && r.r75.label === 'Make a 18-word seed' && r.r75.ready.join() === '12,15,18'
      && r.r100.label === 'Make a 24-word seed' && r.r100.ready.join() === '12,15,18,21,24'
      && r.madeAt51 === 12,
      JSON.stringify(r));

  // 3. it is a finished seed, born hidden, with no ending left to choose
  r = await p.evaluate(`${HELPERS}
    $('diceclr').click();
    $('dicepath').open = true;
    [...document.querySelectorAll('#dicesizes .size')].find(b => b.dataset.w === '12').click();
    $('rolls').value = ${JSON.stringify(ROLLS51)}; $('rolls').dispatchEvent(new Event('input'));
    if (!await wait(() => !$('dicego').disabled)) return { err: 'button never enabled' };
    $('dicego').click();
    if (!await wait(() => $('dseed').value.trim().split(/[ ]+/).length === 12)) return { err: 'no seed' };
    await wait(() => $('dfpv').textContent !== '…');
    return { hidden: $('dseed').classList.contains('shield'),
             phrase: $('dseed').value.trim(),
             endingsHidden: $('out').style.display === 'none',
             chips: document.querySelectorAll('#grid .w').length,
             fp: $('dfpv').textContent, qr: $('dqr').style.display !== 'none' };`);
  chk('a dice seed arrives hidden and complete, with no ending left to pick', !r.err
      && r.hidden && validate(r.phrase) && r.endingsHidden && r.chips === 0 && r.qr
      && /^[0-9a-f]{8}$/.test(r.fp), r.err || JSON.stringify(r));

  // 4. the gate: patterned rolls write nothing on the first press
  r = await p.evaluate(`${HELPERS}
    $('diceclr').click();
    $('dicepath').open = true;
    $('rolls').value = '4'.repeat(50); $('rolls').dispatchEvent(new Event('input'));
    const live = $('dicequal').textContent;
    if (!await wait(() => !$('dicego').disabled)) return { err: 'button never enabled' };
    $('dicego').click();
    await new Promise(r => setTimeout(r, 200));
    const first = { box: $('dseed').value, warn: $('diceweak').style.display,
                    anyway: $('diceanyway').style.display,
                    focused: document.activeElement === $('diceanyway') };
    $('rolls').value = '4'.repeat(51); $('rolls').dispatchEvent(new Event('input'));
    const afterEdit = { warn: $('diceweak').style.display, anyway: $('diceanyway').style.display };
    $('dicego').click(); await new Promise(r => setTimeout(r, 200));
    $('diceanyway').click();
    if (!await wait(() => $('dseed').value.trim().split(/[ ]+/).length === 12)) return { err: 'second press did nothing' };
    return { live, first, afterEdit, made: $('dseed').value.trim().split(/[ ]+/).length };`);
  chk('faked rolls are named, write nothing on the first press, and need a second button',
      !r.err && /do not look rolled/.test(r.live) && r.first.box === ''
      && r.first.warn === 'block' && r.first.anyway === 'block' && r.first.focused === false
      && r.afterEdit.warn === 'none' && r.afterEdit.anyway === 'none' && r.made === 12,
      r.err || JSON.stringify(r));

  // 5. and it does not cry wolf on rolls that were actually rolled
  r = await p.evaluate(`${HELPERS}
    const rnd = n => { let s = ''; const b = new Uint8Array(n * 3); crypto.getRandomValues(b);
      let i = 0; while (s.length < n) { const v = b[i++ % b.length]; if (v < 252) s += (1 + v % 6) } return s };
    const out = {};
    for (const n of [50, 75, 100]) { let bad = 0;
      for (let i = 0; i < 1500; i++) if (assessRolls(rnd(n)).flags.length) bad++;
      out[n] = bad / 1500 * 100 }
    return out;`);
  chk('the roll-quality check does not cry wolf on genuine rolls',
      Math.max(...Object.values(r)) < 2,
      Object.entries(r).map(([n, v]) => `${n}: ${v.toFixed(2)}%`).join(', '));

  // 6. every faked pattern is still caught
  r = await p.evaluate(`${HELPERS}
    const fakes = { allOne: '4'.repeat(100), alternating: '12'.repeat(50),
      countUp: '123456'.repeat(17).slice(0, 100), countDown: '654321'.repeat(17).slice(0, 100),
      threeFaces: '123'.repeat(34).slice(0, 100).split('').sort(() => 0.4).join(''),
      block: '415263142536'.repeat(9).slice(0, 100) };
    const out = {};
    for (const k in fakes) out[k] = assessRolls(fakes[k]).flags.length > 0;
    return out;`);
  chk('every faked rolling pattern is still caught',
      Object.values(r).every(Boolean), JSON.stringify(r));

  // The "keep these numbers secure" warning lives in the dice panel's
  // subheading. It lived in the roll field's placeholder for a while, and a
  // placeholder does not scroll: at 390px it was clipped after two lines, so the
  // warning never reached a phone. The subheading is ordinary text inside the
  // <summary>, so it cannot be clipped and it is read before the panel opens.
  r = await p.evaluate(`${HELPERS}
    const sub = document.querySelector('#dicepath .pathsub');
    const t = sub ? sub.textContent : '';
    return {t, seed: /seed/i.test(t),
            guarded: /secure|reveal|secret|take the wallet/i.test(t),
            beforeOpening: !!sub && !!sub.closest('summary')};`);
  chk('the dice panel warns before anything is typed that the numbers reveal the seed',
      r.seed && r.guarded && r.beforeOpening, r.t);

  // The eye used to appear only once a roll was typed, so the field could not be
  // hidden before the first number went in. It is offered from the start now,
  // and typing must not lift a blur already set.
  r = await p.evaluate(`${HELPERS}
    const f = $('rolls'); f.value = ''; f.dispatchEvent(new Event('input'));
    await new Promise(z => setTimeout(z, 50));
    const eyeWhenEmpty = getComputedStyle($('rollctl')).display !== 'none';
    if (f.classList.contains('shield')) $('dicepeek').click();
    $('dicepeek').click();
    const hiddenFirst = f.classList.contains('shield');
    f.value = '4312'; f.dispatchEvent(new Event('input'));
    await new Promise(z => setTimeout(z, 50));
    const stillHidden = f.classList.contains('shield');
    $('dicepeek').click(); f.value = ''; f.dispatchEvent(new Event('input'));
    return {eyeWhenEmpty, hiddenFirst, stillHidden};`);
  chk('the rolls can be hidden before the first is typed, and stay hidden while typing',
      r.eyeWhenEmpty && r.hiddenFirst && r.stillHidden, JSON.stringify(r));

  // A paste arrives whole, so it arrives hidden: eleven pasted words used to sit
  // on screen in clear the moment they landed. And with the box hidden, an
  // error line must not spell out the word it objects to, since a misspelt word
  // of a seed is most of that word. Places, never words.
  r = await p.evaluate(`${HELPERS}
    const tick = () => new Promise(z=>setTimeout(z,80));
    $('finishpath').open = true; await tick(); $('clr').click();
    const f = $('in');
    f.value = 'abandon abandon'; f.dispatchEvent(new Event('input'));
    if (f.classList.contains('shield')) $('peek').click();
    const typedShown = !f.classList.contains('shield') && $('peek').getAttribute('aria-pressed') === 'true';
    f.dispatchEvent(new ClipboardEvent('paste', {bubbles:true, cancelable:true}));
    f.value = 'abandon abandon zzbadword abandon abandon abandon abandon abandon abandon abandon abandon';
    f.dispatchEvent(new Event('input'));
    const pasteHidden = typedShown && f.classList.contains('shield') && $('inctl').style.display !== 'none'
                     && $('peek').getAttribute('aria-pressed') === 'false'
                     && $('peekslash').style.display === 'none';
    $('go').click(); await wait(()=>$('st').textContent);
    const st = $('st').textContent;
    f.value += ' about'; f.dispatchEvent(new Event('input'));
    const note = $('invalidnote').textContent;
    $('clr').click();
    $('dicepath').open = true; await tick();
    if ($('rolls').classList.contains('shield')) $('dicepeek').click();
    const rollsShownFirst = !$('rolls').classList.contains('shield');
    $('rolls').dispatchEvent(new ClipboardEvent('paste', {bubbles:true, cancelable:true}));
    const rollsHidden = $('rolls').classList.contains('shield');
    $('diceclr').click();
    return {pasteHidden, st, note, rollsShownFirst, rollsHidden};`);
  chk('a paste arrives hidden, and a word off the list is named by its place, not spelled out',
      r.pasteHidden && r.rollsShownFirst && r.rollsHidden
      && /^✕ +Word 3 is not a BIP-39 word\.$/.test(r.st) && /Word 3 is not/.test(r.note)
      && !/zzbadword/.test(r.st + r.note), JSON.stringify(r));

  // An emoji is two UTF-16 units. Splitting the input by unit once reported a
  // single pasted die as two replacement marks. Named whole, or not at all.
  r = await p.evaluate(`${HELPERS}
    const f = $('rolls'); f.value = '🎲'; f.dispatchEvent(new Event('input'));
    await new Promise(z => setTimeout(z, 80));
    const msg = $('dicebad').textContent;
    f.value = ''; f.dispatchEvent(new Event('input'));
    const broken = [...msg].some(c => { const n = c.codePointAt(0);
      return (n >= 0xD800 && n <= 0xDFFF) || n === 0xFFFD; });
    return {msg, broken, named: msg.indexOf('🎲') > -1};`);
  chk('a stray character in the rolls is named whole, not split in half',
      r.named && !r.broken, r.msg);

  // .dicewarn is shared by the stale, weak-rolls and repeat warnings. Removing
  // the standing warning box once took the CSS with it and stripped the red off
  // all three, including the one that gates a faked-roll generate. Nothing else
  // in the suite noticed.
  r = await p.evaluate(`${HELPERS}
    return ['dicestale','diceweak','diceagain'].map(id =>
      ({id, border: getComputedStyle($(id)).borderTopStyle}));`);
  chk('the mid-flow dice warnings still look like warnings',
      r.every(x => x.border === 'solid'), JSON.stringify(r));

  // Three panels, three jobs, three fields. The point of the split is that they
  // do not share: each keeps its own controls and its own seed, and pressing
  // Clear in one must leave the other two alone.
  r = await p.evaluate(`${HELPERS}
    const P = ['makepath','dicepath','finishpath'].map($);
    P.forEach(d => d.open = false);
    const atLoad = P.map(d => d.open);
    P[0].querySelector('.pathbtn').click(); await new Promise(r=>setTimeout(r,80));
    const afterMake = P.map(d => d.open);
    P[1].querySelector('.pathbtn').click(); await new Promise(r=>setTimeout(r,80));
    const afterRoll = P.map(d => d.open);
    return { atLoad, afterMake, afterRoll,
      labels: [...document.querySelectorAll('.pathbtn')].map(b => b.textContent),
      // each panel owns its controls and its field
      ownControls: $('makepath').contains($('genfull')) && $('makepath').contains($('gseed'))
                && $('dicepath').contains($('rolls'))   && $('dicepath').contains($('dseed'))
                && $('finishpath').contains($('go'))    && $('finishpath').contains($('in'))
                && $('finishpath').contains($('out')),
      // and nothing of one panel lives inside another
      noBleed: !$('makepath').contains($('in')) && !$('makepath').contains($('dseed'))
            && !$('dicepath').contains($('gseed')) && !$('finishpath').contains($('gseed')) };`);
  chk('three panels open one at a time, each holding only its own controls',
      Array.isArray(r.atLoad) && r.atLoad.join()==='false,false,false'
      && r.afterMake.join()==='true,false,false' && r.afterRoll.join()==='false,true,false'
      && r.ownControls && r.noBleed && r.labels.length===3,
      JSON.stringify(r));

  // A Clear must not reach past its own panel. Panels no longer hold anything at
  // the same time — closing one empties it — so the neighbours are planted
  // directly and have to survive. A Clear wired to scrubDerived(), which wipes
  // every field on the page, is what this catches.
  r = await p.evaluate(`${HELPERS}
    // the verification card belongs to no panel, so no Clear may close it
    const plant = () => { $('gseed').value='PLANT-MAKE'; $('dseed').value='PLANT-ROLL';
                          $('rolls').value='123456';    $('in').value='PLANT-FINISH';
                          $('testout').style.display='block' };
    const held = () => [$('gseed').value, $('dseed').value, $('rolls').value, $('in').value,
                        $('testout').style.display];
    plant(); $('clr').click();     const afterFinish = held();
    plant(); $('gclr').click();    const afterMake   = held();
    plant(); $('diceclr').click(); const afterRoll   = held();
    // and the two generators really are separate: same page, two different seeds
    const tick = () => new Promise(z=>setTimeout(z,80));
    $('makepath').open=true; await tick();
    $('genlen').value='12'; $('genfull').click();
    if(!await wait(()=>$('gseed').value)) return {err:'panel 1 timeout'};
    const made = $('gseed').value;
    $('dicepath').open=true; await tick();
    $('rolls').value=${JSON.stringify(ROLLS51)}; $('rolls').dispatchEvent(new Event('input'));
    if(!await wait(()=>!$('dicego').disabled)) return {err:'dice never armed'};
    $('dicego').click();
    if(!await wait(()=>$('dseed').value)) return {err:'panel 2 timeout'};
    return { afterFinish, afterMake, afterRoll, distinct: made !== $('dseed').value };`);
  chk('each Clear touches only its own panel, and the panels do not share a seed',
      !r.err && r.distinct
      && r.afterFinish.join()==='PLANT-MAKE,PLANT-ROLL,123456,,block'
      && r.afterMake.join()===',PLANT-ROLL,123456,PLANT-FINISH,block'
      && r.afterRoll.join()==='PLANT-MAKE,,,PLANT-FINISH,block',
      r.err || JSON.stringify(r));

  // Invariant 7 used to govern one field and now governs three: a seed in any of
  // them is born blurred and must not survive into a saved copy. Checked one
  // panel at a time, because an open panel is the only one holding anything.
  r = await p.evaluate(`${HELPERS}
    const tick = () => new Promise(z=>setTimeout(z,80));
    // what File > Save Page As would write, right now
    const saved = () => '<!doctype html>' + document.documentElement.outerHTML;
    const out = {born: [], fps: [], seedsInBytes: false, fpsInBytes: false};
    const look = (seed, fp) => {
      const doc = saved();
      out.fps.push(fp);
      if (!seed) { out.err = 'empty seed'; return }
      if (doc.includes(seed)) out.seedsInBytes = true;
      if (doc.includes(fp))   out.fpsInBytes   = true;
    };
    $('makepath').open=true; await tick();
    $('genlen').value='12'; $('genfull').click();
    if(!await wait(()=>$('gseed').value)) return {err:'panel 1 timeout'};
    if(!await wait(()=>$('gfpv').textContent!=='…')) return {err:'panel 1 fp timeout'};
    out.born.push($('gseed').classList.contains('shield'));
    look($('gseed').value, $('gfpv').textContent);

    $('dicepath').open=true; await tick();
    $('rolls').value=${JSON.stringify(ROLLS51)}; $('rolls').dispatchEvent(new Event('input'));
    if(!await wait(()=>!$('dicego').disabled)) return {err:'dice never armed'};
    $('dicego').click();
    if(!await wait(()=>$('dseed').value)) return {err:'panel 2 timeout'};
    if(!await wait(()=>$('dfpv').textContent!=='…')) return {err:'panel 2 fp timeout'};
    out.born.push($('dseed').classList.contains('shield'));
    look($('dseed').value, $('dfpv').textContent);
    return out;`);
  chk('seeds in every panel are born hidden and never reach a saved copy',
      !r.err && r.born.length===2 && r.born.every(Boolean)
      && r.fps.length===2 && r.fps.every(f => /^[0-9a-f]{8}$/.test(f))
      && !r.seedsInBytes && r.fpsInBytes,
      r.err || JSON.stringify(r));

  // 8. the heading survives a phone. A fixed-width button beside a flexible
  // title collapsed it to one word per line at 320px, which overflowed nothing
  // and so passed every check there was.
  // The bar is "not one word per line", measured against the heading's own
  // word count rather than a fixed line count, because the lines depend on
  // the font the machine resolves for system-ui: San Francisco on a Mac fits
  // "Finish a seed you already have" in 3 lines at 320px, DejaVu Sans on a
  // Linux runner takes 4, and a fixed `lines <= 3` failed in CI for that
  // reason alone while the regression it guards against (6 lines) would still
  // be caught either way.
  await p.setViewport(320, 700);
  r = await p.evaluate(`${HELPERS}
    $('makepath').open = false; $('dicepath').open = false;
    await new Promise(r => setTimeout(r, 120));
    return [...document.querySelectorAll('.pathtitle')].map(e => {
      const s = getComputedStyle(e), h = e.getBoundingClientRect().height;
      return { w: Math.round(e.getBoundingClientRect().width),
               words: e.textContent.trim().split(/[ ]+/).length,
               lines: Math.round(h / parseFloat(s.lineHeight || 20)) } });`);
  chk('path headings still read on a 320px screen',
      r.every(t => t.w >= 120 && t.lines < t.words),
      JSON.stringify(r));
  await p.setViewport(1280, 900);

  await p.close();
}

// Chrome keeps each tab's form state in the session file in its profile, on
// disk, for as long as the profile exists, and that state holds what a field
// contains unless the field says autocomplete="off". The two boxes that only
// show a made seed lacked it until v1.8.7, so a seed from Generate or from dice
// outlived the browser in Default/Sessions. So: make both, give Chrome time to
// save its session, close it the way a person would, and search the profile.
// A field planted without the attribute has to turn up there, or Chrome saved
// nothing at all and the search proves nothing. Runs last: it ends the browser.
async function profileCheck(browser, base) {
  console.log('\n--- what the browser keeps on disk ---');
  const p = await openPage(browser, base + '/');
  const r = await p.evaluate(`${HELPERS}
    const tick = ms => new Promise(z=>setTimeout(z,ms));
    const control = document.createElement('textarea');
    control.value = 'profile control ' + crypto.randomUUID();
    document.body.appendChild(control);
    $('makepath').open = true; await tick(80);
    $('genlen').value='24'; $('genfull').click();
    if(!await wait(()=>$('gseed').value)) return {err:'panel 1 timeout'};
    const made = $('gseed').value;
    await tick(3500);                       // left on screen while it is copied out
    $('dicepath').open = true; await tick(80);
    $('rolls').value=${JSON.stringify(ROLLS100)}; $('rolls').dispatchEvent(new Event('input'));
    if(!await wait(()=>!$('dicego').disabled)) return {err:'dice never armed'};
    $('dicego').click();
    if(!await wait(()=>$('dseed').value)) return {err:'panel 2 timeout'};
    const rolled = $('dseed').value;
    await tick(3500);
    return {control: control.value, made, rolled};`);
  if (r.err) { chk('nothing the page makes is kept in the browser profile', false, r.err); return; }
  const exited = new Promise(z => browser.proc.once('exit', z));
  await connect(browser.wsUrl).send('Browser.close').catch(() => {});
  await Promise.race([exited, new Promise(z => setTimeout(z, 10000))]);
  const needles = { control: r.control, 'panel 1 seed': r.made.split(' ').slice(0, 4).join(' '),
    'dice seed': r.rolled.split(' ').slice(0, 4).join(' '), rolls: ROLLS100.slice(0, 32) };
  const found = new Set();
  const walk = d => { for (const f of fs.readdirSync(d)) {
    const f2 = path.join(d, f); let st; try { st = fs.lstatSync(f2) } catch { continue }
    if (st.isDirectory()) walk(f2);
    else if (st.isFile()) { const buf = fs.readFileSync(f2);
      for (const [k, v] of Object.entries(needles))
        if (buf.includes(Buffer.from(v, 'utf16le')) || buf.includes(Buffer.from(v, 'utf8'))) found.add(k); } } };
  walk(browser.dir);
  const leaked = [...found].filter(k => k !== 'control');
  chk('nothing the page makes is kept in the browser profile',
    found.has('control') && leaked.length === 0,
    !found.has('control') ? 'Chrome saved no form state this run, so the search proves nothing'
      : leaked.length ? 'on disk after closing: ' + leaked.join(', ') : 'searched after closing Chrome');
}

async function calibrate(browser, fileUrl) {
  console.log('\n--- strength read-out calibration (4,000 draws per length) ---');
  const p = await openPage(browser, fileUrl);
  const r = await p.evaluate(`
    const out={false_alarms:{},patterns:{}};
    // uniform words, masked to 11 bits: what a generator hands assess()
    const randomWords=n=>[...crypto.getRandomValues(new Uint16Array(n))].map(v=>WORDS[v&2047]);
    for (const L of [11,14,17,20,23]) {
      let flagged=0;
      for (let i=0;i<4000;i++) if (assess(randomWords(L)).flags.length) flagged++;
      out.false_alarms[L]=+(flagged/4000*100).toFixed(3);
    }
    const at=i=>WORDS[i];
    const cases={
      'identical x11':Array(11).fill('abandon'),
      'identical x23':Array(23).fill('zoo'),
      'two alternating':Array.from({length:11},(_,i)=>i%2?'zoo':'abandon'),
      'wordlist order':Array.from({length:11},(_,i)=>at(i*37)),
      'reverse order':Array.from({length:11},(_,i)=>at(i*37)).reverse(),
      'narrow slice':Array.from({length:11},(_,i)=>at(100+i*7)),
      'one first letter':WORDS.filter(w=>w[0]==='s').slice(0,11),
      'first 11 of list':WORDS.slice(0,11),
      'consecutive run':WORDS.slice(900,923),
    };
    for (const [k,v] of Object.entries(cases)) {
      const a=assess(v);
      out.patterns[k]={caught:a.flags.length>0,bits:Math.round(a.bits),ceiling:a.ceiling};
    }
    return out;`);
  console.log('  false alarms on genuine random draws — these should stay near zero:');
  for (const [L, pct] of Object.entries(r.false_alarms))
    console.log(`    ${String(L).padStart(2)} words: ${String(pct).padStart(6)}%`);
  console.log('  hand-picking patterns — every one must be caught:');
  let missed = 0;
  for (const [k, v] of Object.entries(r.patterns)) {
    if (!v.caught) missed++;
    console.log(`    ${v.caught ? 'caught ' : 'MISSED!'} ${k.padEnd(18)} ${v.bits}/${v.ceiling} bits`);
  }
  chk('every hand-picking pattern is still caught', missed === 0, `${missed} missed`);
  const worst = Math.max(...Object.values(r.false_alarms));
  chk('false alarms stay under 2% at every length', worst < 2, `worst ${worst}%`);
  await p.close();
}

/* ---- run -------------------------------------------------------------- */
(async () => {
  const bin = findChrome();
  if (!bin) {
    console.error('Could not find Chrome. Install it, or set CHROME to the binary.');
    process.exit(2);
  }
  sourceChecks();

  const server = http.createServer((req, res) => {
    // two synthetic pages: one that frames the tool the way an attacker would,
    // and one to navigate away to so the back button can bring the tool back
    if (req.url.startsWith('/framer')) {
      const sandbox = req.url.includes('sandbox') ? ' sandbox="allow-scripts"' : '';
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(`<!doctype html><title>not this site</title><body style="margin:0">
        <h1>Totally Legit Wallet Helper</h1>
        <iframe id="f" src="/index.html" width="900" height="700"${sandbox}></iframe>`);
    }
    if (req.url.startsWith('/away')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end('<!doctype html><title>away</title><body>elsewhere');
    }
    if (req.url.startsWith('/snapshot')) {
      // index.html the way File → Save Page As writes it mid-use: everything
      // the page derived from a seed serialized in, the seed itself not. Three
      // values matter — SNAP_NOTE, which names an actual word of the seed,
      // SNAP_CHIP, which IS that word, marked as the chosen ending, and
      // SNAP_FP, the wallet's master fingerprint. The page must not carry any
      // of them out of a saved file.
      return fs.readFile(path.join(ROOT, 'index.html'), 'utf8', (err, s) => {
        if (err) { res.writeHead(404); return res.end(); }
        // 127 unremarkable endings and the one the reader chose, marked the way
        // clicking a chip marks it — the seed's own final word, sitting in the
        // document under a class that says it was picked.
        const chips = Array.from({length: 127},
          (_, i) => `<div class="w">cand${i}</div>`).join('') + SNAP_CHIP;
        // Every planting must land. One that silently missed meant its sentinel
        // was never in the snapshot, and the scrub check passed on nothing: the
        // status line's did exactly that from v1.8.6, when #st gained its
        // role and aria-live attributes and this needle stopped matching.
        for (const [from, to] of [
          ['<textarea id="in"',
           '<textarea class="shield" id="in"'],
          ['<div class="inwrap" id="inwrap">',
           '<div class="inwrap on fp" id="inwrap">'],
          ['<div class="inctl" id="inctl" style="display:none">',
           '<div class="inctl" id="inctl" style="display: flex;">'],
          ['<div id="out" style="display:none">',
           '<div id="out" style="display: block;">'],
          ['<div class="h on" id="outlbl"></div>',
           '<div class="h on" id="outlbl">Word 12 · 128 valid endings</div>'],
          ['<div class="grid" id="grid" translate="no"></div>',
           `<div class="grid" id="grid" translate="no">${chips}</div>`],
          ['<div class="hint" id="randnote" style="display:none" translate="no"></div>',
           `<div class="hint" id="randnote" style="display: block;" translate="no">${SNAP_NOTE}</div>`],
          ['<div class="status" id="st" role="status" aria-live="polite"></div>',
           '<div class="status ok" id="st" role="status" aria-live="polite">✓  Complete 12-word seed in the box above.</div>'],
          ['<b id="infpv" translate="no">…</b>',
           `<b id="infpv" translate="no">${SNAP_FP}</b>`],
          ['<b id="gfpv" translate="no">…</b>',
           `<b id="gfpv" translate="no">${SNAP_FP_MADE}</b>`],
          ['<b id="dfpv" translate="no">…</b>',
           `<b id="dfpv" translate="no">${SNAP_FP_ROLL}</b>`],
          ['<div class="infp" id="gfp" style="display:none">',
           '<div class="infp" id="gfp" style="display: block;">'],
          ['<div class="infp" id="dfp" style="display:none">',
           '<div class="infp" id="dfp" style="display: block;">'],
          ['<div class="infp" id="infp" style="display:none">',
           '<div class="infp" id="infp" style="display: block;">'],
          ['<div class="meter" id="meter" style="display:none">',
           '<div class="meter" id="meter" style="display: block;">'],
          ['<div class="hint" id="dicequal"></div>',
           `<div class="hint bad-c" id="dicequal">\u26a0\ufe0e These rolls do not look rolled \u2014 ${SNAP_ROLLQ}.</div>`],
          ['<span class="rollnum" id="dicecount">0</span>',
           '<span class="rollnum" id="dicecount">73 of 100</span>'],
        ]) {
          if (!s.includes(from)) throw new Error('snapshot planting missed: ' + from);
          s = s.replace(from, to);
        }
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(s);
      });
    }
    const f = path.join(ROOT, req.url === '/' ? 'index.html' : path.normalize(req.url).replace(/^(\.\.[\/\\])+/, ''));
    fs.readFile(f, (err, data) => {
      if (err) { res.writeHead(404); res.end(); return; }
      res.writeHead(200, { 'Content-Type': f.endsWith('.html') ? 'text/html; charset=utf-8' : 'text/plain' });
      res.end(data);
    });
  });
  // port 0: the OS assigns a free one, so this never collides with a dev
  // server someone already has running on the usual port
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const PORT = server.address().port;

  const browser = await launch(bin);
  try {
    const fileUrl = pathToFileURL(PAGE).href;
    await pageChecks(browser, fileUrl, `http://localhost:${PORT}/`);
    await guardChecks(browser, `http://localhost:${PORT}`);
    await diceChecks(browser, `http://localhost:${PORT}`);
    if (process.argv.includes('--calibrate')) await calibrate(browser, fileUrl);
    await profileCheck(browser, `http://localhost:${PORT}`);
  } finally {
    browser.proc.kill();
    server.close();
    // throwaway: remove it rather than leave a Chrome profile behind every run
    await new Promise(z => setTimeout(z, 500));
    try { fs.rmSync(browser.dir, { recursive: true, force: true, maxRetries: 5 }) } catch {}
  }
  console.log(`\n${fails === 0 ? `all ${count} checks passed` : `${fails} of ${count} checks FAILED`}`);
  process.exit(fails === 0 ? 0 : 1);
})().catch(e => { console.error('\nverify.js could not run:', e.message); process.exit(2); });
