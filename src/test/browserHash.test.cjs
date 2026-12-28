const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { execFileSync } = require('node:child_process');
const { webcrypto, createHash } = require('node:crypto');
const vm = require('node:vm');

function load(crypto) {
  const window = {};
  const context = vm.createContext({ window, crypto, atob, btoa });
  for (const script of ['clientAnalyzer', 'exportUtils', 'samples']) {
    vm.runInContext(readFileSync('public/js/' + script + '.js', 'utf8'), context);
  }
  return window;
}

const { ClientAnalyzer: browser, ExportUtils: exportsApi, EMAIL_SAMPLES } = load(webcrypto);
const binary = Buffer.from([0, 255, 128, 13, 10, 32, 0]);
const base64 = binary.toString('base64');
const expected = bytes => createHash('sha256').update(bytes).digest('hex');
function part(data, name = 'test.bin', encoding = 'base64') {
  return '--test\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="'
    + name + '"\r\nContent-Transfer-Encoding: ' + encoding + '\r\n\r\n' + data + '\r\n';
}
function email(...parts) {
  return 'From: x@site.test\r\nContent-Type: multipart/mixed; boundary="test"\r\n\r\n'
    + parts.join('') + '--test--\r\n';
}
async function finding(data, encoding) {
  return (await browser.analyze(email(part(data, 'x', encoding)))).attachmentFindings[0];
}

test('empty attachment', async () => {
  assert.equal((await finding('')).sha256, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});
test('abc', async () => {
  assert.equal((await finding('YWJj')).sha256, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});
test('binary data, MIME wrapping, filenames and same-length changes', async () => {
  const r = await browser.analyze(email(part(base64), part(base64.slice(0, 4) + '\r\n' + base64.slice(4), 'other'),
    part('AQIDBAUGBw==')));
  const [a, b, c] = r.attachmentFindings;
  assert.equal(a.sizeBytes, binary.length);
  assert.equal(a.sha256, expected(binary));
  assert.equal(a.sha256, b.sha256);
  assert.notEqual(a.sha256, c.sha256);
  assert.equal(r.extractedIocs.filter(i => i.startsWith('SHA256:')).length, 2);
});
test('quoted-printable bytes and 7bit whitespace', async () => {
  assert.equal((await finding('=00=FF=80=\r\n=0D=0A=20=00', 'quoted-printable')).sha256, expected(binary));
  const text = ' abc--test  \r\n';
  assert.equal((await finding(text, '7bit')).sha256, expected(text));
});
test('invalid or ambiguous encodings', async () => {
  for (const [data, enc] of [['%%%x'], ['YQ='], ['YR=='], ['=qq', 'quoted-printable'], ['abc', 'unknown'],
    ['YWJj', 'base64\r\nContent-Transfer-Encoding: 7bit']]) {
    const a = await finding(data, enc);
    assert.equal(a.sha256, null);
    assert.match(a.hashError, /encoding/);
  }
});
test('missing Web Crypto and rejected digest', async () => {
  for (const crypto of [undefined, {}, { subtle: { digest: async () => { throw Error(); } } }]) {
    const result = await load(crypto).ClientAnalyzer.analyze(email(part(base64)));
    assert.equal(result.attachmentFindings[0].sha256, null);
    assert.match(result.attachmentFindings[0].hashError, /Web Crypto/);
    assert.ok(!result.extractedIocs.some(i => i.startsWith('SHA256:')));
  }
});
test('Java and browser SHA-256 agree on decoded bytes', async () => {
  const vectors = [Buffer.alloc(0), Buffer.from('abc'), binary];
  const java = execFileSync('java', ['-cp', 'bin', 'test.BrowserHashReference', ...vectors.map(v => v.toString('hex'))],
    { encoding: 'utf8' }).trim().split(/\r?\n/);
  for (const [i, v] of vectors.entries()) assert.equal((await finding(v.toString('base64'))).sha256, java[i]);
});
test('JSON and CSV exclude invalid hash indicators and preserve valid siblings', async () => {
  const result = await browser.analyze(email(part('???'), part(base64)));
  result.extractedIocs.push('SHA256:unavailable');
  let output;
  exportsApi.downloadFile = (_, data) => { output = data; };
  exportsApi.exportStixJson(result);
  const json = JSON.parse(output);
  assert.equal(json.x_attachments[0].sha256, null);
  assert.equal(json.x_attachments[0].sha256_status, 'unavailable');
  assert.deepEqual(json.objects.filter(o => o.type === 'file').map(o => o.hashes['SHA-256']), [expected(binary)]);
  exportsApi.exportCsvIocs(result);
  assert.ok(output.includes(expected(binary)));
  assert.doesNotMatch(output, /unavailable|null/);
});
test('truncated MIME rejects visibly to caller', async () => {
  await assert.rejects(browser.analyze(email(part(base64)).replace('--test--', '')), /incomplete/i);
});
test('browser smoke, all samples and Phase 6.1 findings', async () => {
  for (const sample of EMAIL_SAMPLES) assert.ok((await browser.analyze(sample.content)).threatLevel);
  const raw = 'From: x@site.test\r\nReturn-Path: <>\r\nContent-Type: text/html\r\n\r\n';
  const r = await browser.analyze(raw + '<p>Hello</p>');
  assert.equal(r.threatLevel, 'LOW RISK');
  assert.equal(r.headerFindings.find(h => h.checkName.includes('Alignment')).status, 'NOT_FOUND');
  assert.equal((await browser.analyze(raw + '<ScRiPt><script>')).contentScore, 25);
});

function dashboard(location, fetch) {
  const elements = new Map();
  const element = () => ({
    style: {}, children: [], value: '',
    addEventListener(name, callback) { this[name] = callback; },
    appendChild(child) { this.children.push(child); },
    scrollIntoView() {}
  });
  const get = id => {
    if (!elements.has(id)) elements.set(id, element());
    return elements.get(id);
  };
  const document = {
    body: { setAttribute() {} }, getElementById: get, createElement: element,
    querySelectorAll: () => [], addEventListener: (_, init) => init()
  };
  const errors = [];
  vm.runInNewContext(readFileSync('public/js/app.js', 'utf8'), {
    document, window: { EMAIL_SAMPLES: [], location }, ClientAnalyzer: browser, TextEncoder,
    fetch, setTimeout() {}, console: { error: e => errors.push(e) },
    Charts: { updateGauge() {}, updateSubScores() {} }
  });
  return { get, errors };
}

test('dashboard awaits analysis, escapes evidence and hides stale results on error', async () => {
  const { get, errors } = dashboard();
  const input = get('raw-email-input');
  input.value = email(part('???', '<img>'), part(base64));
  await get('analyze-btn').click();
  assert.deepEqual(errors, []);
  const [bad, good] = get('attachments-tbody').children;
  assert.match(bad.innerHTML, /SHA-256 unavailable/);
  assert.match(bad.innerHTML, /&lt;img&gt;/);
  assert.ok(good.innerHTML.includes(expected(binary)));
  assert.equal(get('results-section').style.display, 'block');
  input.value = input.value.replace('--test--', '');
  await get('analyze-btn').click();
  assert.equal(errors.length, 1);
  assert.match(get('toast-container').children.at(-1).innerHTML, /Analysis error/);
  assert.equal(get('results-section').style.display, 'none');
});

test('hosted dashboard never probes or submits to the host API', async () => {
  for (const protocol of ['https:', 'http:', 'file:']) {
    const calls = [];
    const { get } = dashboard({ protocol, hostname: 'demo.example' }, async url => {
      calls.push(url);
      return { ok: true, json: async () => ({ service: 'PhishGuard Pro Engine' }) };
    });
    get('raw-email-input').value = email(part(base64));
    await get('analyze-btn').click();
    assert.deepEqual(calls, []);
    assert.equal(get('results-section').style.display, 'block');
  }
});

test('dashboard refuses oversized UTF-8 input and files before analysis', async () => {
  const { get } = dashboard();
  get('raw-email-input').value = '\u00e9'.repeat(524289);
  await get('analyze-btn').click();
  get('file-input').change({ target: { files: [{ size: 1048577 }] } });
  assert.equal(get('toast-container').children.filter(e => e.innerHTML.includes('1 MiB')).length, 2);
  assert.equal(get('results-section').style.display, 'none');
});

test('CSV treats formula-leading filenames as text and escapes quotes', async () => {
  const values = ['=1+1', '  +1', '-1', '\t@demo', '=1,"demo"'];
  let output;
  exportsApi.downloadFile = (_, data) => { output = data; };
  exportsApi.exportCsvIocs({ extractedIocs: values.map(v => 'FILE:' + v), overallScore: 0, threatLevel: 'LOW RISK' });
  for (const value of values) assert.ok(output.includes('"FILE","\'' + value.replaceAll('"', '""') + '",'));
});

test('oversized host labels skip edit-distance allocation', async () => {
  const client = load(webcrypto).ClientAnalyzer;
  client.levenshtein = () => assert.fail('unnecessary distance calculation');
  const r = await client.analyze('From: x@example.test\r\n\r\nhttp://' + 'a'.repeat(512) + '.example');
  assert.equal(r.urlFindings.length, 1);
});

test('published demo messages match reserved-domain fixtures', () => {
  const names = readFileSync('evaluation/labels.csv', 'utf8').trim().split(/\r?\n/).slice(1);
  assert.equal(EMAIL_SAMPLES.length, 6);
  assert.equal(names.length, 6);
  for (const [i, sample] of EMAIL_SAMPLES.entries()) {
    const file = readFileSync('samples/' + names[i].split(',')[0], 'utf8');
    assert.equal(sample.content.trim().replaceAll('\r', ''), file.trim().replaceAll('\r', ''));
    for (const [, host] of file.matchAll(/(?:https?:\/\/|@)([^\s/;>"]+)/gi)) {
      assert.match(host, /\.example$|^192\.0\.2\.\d+$/i);
    }
    for (const [ip] of file.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)) assert.match(ip, /^192\.0\.2\./);
  }
});

test('Java and browser MIME parsing and exports agree on decoded bytes only', async () => {
  const ascii = '  a--test\r\nb \r\n';
  const raw = email(part(base64), part('=00=FF=80=\r\n=0D=0A=20=00', 'q.bin', 'quoted-printable'),
    part(ascii, 'a.txt', '7bit'), part(''), part('YW!Jj'), part('abc', 'u.bin', 'binary'),
    part('=XX', 'bad.bin', 'quoted-printable'), part('Zh=='),
    part('YWJj', 'duplicate.bin', '7bit\r\nContent-Transfer-Encoding: base64'));
  const hashes = [expected(binary), expected(binary), expected(ascii), expected(''), null, null, null, null, null];
  const valid = [...new Set(hashes.filter(Boolean))].sort();
  const java = input => JSON.parse(execFileSync('java', ['-cp', 'bin', 'test.BrowserHashReference'],
    { input, stdio: 'pipe' }));
  for (const r of [java(raw), await browser.analyze(raw)]) {
    assert.deepEqual(Array.from(r.attachmentFindings, a => a.sha256), hashes);
    assert.deepEqual(Array.from(r.extractedIocs).filter(i => i.startsWith('SHA256:')).sort(),
      valid.map(h => 'SHA256:' + h));
    let output;
    exportsApi.downloadFile = (_, data) => { output = data; };
    exportsApi.exportStixJson(r);
    assert.deepEqual(JSON.parse(output).x_attachments.map(a => a.sha256), hashes);
    for (const method of ['exportCsvIocs', 'exportIncidentReportHtml']) {
      exportsApi[method](r);
      assert.deepEqual(output.match(/[a-f0-9]{64}/g).sort(), valid);
      assert.doesNotMatch(output, /SHA256[:,"]+\s*(?:null|unavailable)/i);
    }
  }
  assert.equal(java(part('YWJj').slice(8)).attachmentFindings[0].sha256, expected('abc'));
  assert.throws(() => java(raw.replace('--test--', '')), /Incomplete multipart/);
});
