const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { readFileSync } = require('node:fs');
const vm = require('node:vm');

const window = {};
vm.runInNewContext(readFileSync('public/js/clientAnalyzer.js', 'utf8'), { window });
const ar = 'Authentication-Results: mx.example.test; ';
const from = 'From: sender@example.test\n';
const pass = 'REPORTED_PASS';
const missing = 'NOT_FOUND';
const warn = 'WARNING';
const fail = 'FAIL';
const neutral = 'NEUTRAL';
const cases = [];
function auth(name, fields, statuses, scores, evidence) {
  cases.push([name, fields, r => {
    const reports = r.headerFindings.slice(0, 3);
    assert.deepEqual(reports.map(h => h.status), statuses);
    assert.deepEqual(reports.map(h => h.scoreImpact), scores);
    for (const h of reports) assert.match(h.details, /untrusted and not independently verified/);
    if (evidence) assert.match(reports[0].details, evidence);
  }]);
}
const absent = [missing, missing, missing];
const defaults = [12, 10, 10];
auth('missing reports', from, absent, defaults);
auth('explicit absence', ar + 'none', absent, defaults);
auth('contradictory absence', ar + 'none; spf=pass', [warn, missing, missing], defaults, /ambiguous/);
auth('broken service identifier', 'Authentication-Results: mx..example.test; spf=pass', [warn, warn, warn], defaults);
auth('multiple Received-SPF tokens', 'Received-SPF: pass fail', [warn, missing, missing], defaults);
auth('multiple Received-SPF fields', 'Received-SPF: pass\nReceived-SPF: fail', [warn, missing, missing], [30, 10, 10], /Conflicting/);
auth('quoted and escaped separators', ar + 'dkim=fail reason="bad \\"; spf=pass; dmarc=pass"', [missing, fail, missing], [12, 25, 10]);
auth('mixed case and folding', 'aUthEntication-rEsults: MX.Example.test;\n SpF = PaSs (relay);\n\tDkim/1=PASS header.d=example.test;\n DMARC=PASS header.from=example.test', [pass, pass, pass], [0, 0, 0]);
auth('failures with properties', ar + 'spf=hardfail; dkim=fail reason="bad signature"; dmarc=fail action=reject', [fail, fail, fail], [30, 25, 25]);
auth('Received-SPF only uses leading SPF token', 'Received-SPF: SoftFail (dkim=pass; dmarc=pass) client-ip=192.0.2.1;', [warn, missing, missing], [18, 10, 10]);
auth('Received-SPF pass', 'RECEIVED-SPF: Pass (reported)', [pass, missing, missing], [0, 10, 10]);
auth('invalid Received-SPF', 'Received-SPF: xspf=pass dkim=pass', [warn, missing, missing], defaults, /malformed/);
auth('neutral and none', ar + 'spf=neutral; dkim=none; dmarc=none', [neutral, neutral, neutral], [8, 10, 10]);
auth('temporary and permanent errors', ar + 'spf=temperror; dkim=permerror; dmarc=temperror', [warn, warn, warn], defaults);
auth('signature alone is inconclusive', 'DKIM-Signature: v=1; d=example.test; b=abc', [missing, warn, missing], [12, 5, 10]);
auth('duplicate matching claims', ar + 'spf=pass\nReceived-SPF: PASS', [pass, missing, missing], [0, 10, 10], /Repeated/);
for (const [a, b] of [['pass', 'fail'], ['fail', 'pass']]) {
  auth('conflicting reports ' + a + ' then ' + b, ar + 'spf=' + a + '; dkim=' + a + '; dmarc=' + b +
    '\n' + ar + 'dkim=' + b + '; dmarc=' + a + '\nReceived-SPF: ' + b, [warn, warn, warn], [30, 25, 25], /Conflicting/);
}
auth('multiple DKIM signatures', ar + 'dkim=pass header.d=example.test; dkim=fail header.d=other.test', [missing, warn, missing], [12, 25, 10]);
auth('malformed duplicate', ar + 'spf=pass; spf=passenger', [warn, missing, missing], defaults, /ambiguous/);
auth('decoy methods and nested comments', ar + 'xspf=pass (test (x); dkim=pass); arc=pass reason="; dmarc=pass; spf=pass"', absent, defaults);
auth('invalid token endings', ar + 'spf=passenger; dkim=pass.more; dmarc=pass=fail', [warn, warn, warn], defaults);
auth('missing service', 'Authentication-Results: spf=pass; dkim=pass', [warn, warn, warn], defaults);
auth('unclosed comment', ar + 'spf=pass (dkim=pass; dmarc=pass', [warn, warn, warn], defaults);
auth('unrelated fields', 'Subject: spf=pass\nDMARC-Filter: dmarc=pass\nX-DKIM: dkim=pass\nConstructor: x', absent, defaults);
auth('body injection', from + 'Subject: hello\n\n' + ar + 'spf=pass; dkim=pass; dmarc=pass', absent, defaults);
auth('headerless body', '\n' + ar + 'spf=pass', absent, defaults);
auth('invalid header name', 'Authentication-Results : mx.example.test; spf=pass', absent, defaults);
auth('malformed field cannot hide a conflicting report', ar + 'spf=pass\nBad Field: ignored\nReceived-SPF: fail',
  [warn, missing, missing], [30, 10, 10], /Conflicting/);
auth('plain text followed by fake field', 'Hello\n' + ar + 'spf=pass', absent, defaults);
const find = (r, key) => r.headerFindings.find(h => h.checkName.startsWith(key));
const path = 'Return-Path: <bounce@example.test>';
for (const invalid of ['a..b@example.test', 'a@bad..test', 'one@example.test, two@example.test',
  '<a@example.test> extra', 'a@example.test\nFrom: b@example.test']) {
  cases.push(['ambiguous From ' + invalid.replace('\n', ' '), 'From: ' + invalid + '\n' + path, r => {
    assert.equal(find(r, 'Sender Alignment').status, missing);
    assert.ok(!r.extractedIocs.some(i => /^(EMAIL|DOMAIN):/.test(i)));
  }]);
}
cases.push(['duplicate Return-Path', from + path + '\n' + path, r => assert.equal(find(r, 'Sender Alignment').status, missing)]);
cases.push(['forwarder and matching Reply-To', 'From: "Example, Team"\n <a@EXAMPLE.test>\nReturn-Path: <bounce@forward.test>\nReply-To: Team <b@example.test>', r => {
  assert.equal(find(r, 'Sender Alignment').scoreImpact, 22);
  assert.equal(find(r, 'Reply-To'), undefined);
}]);
cases.push(['different Reply-To domain', from + 'Reply-To: <user@other.test>', r => assert.equal(find(r, 'Reply-To').scoreImpact, 15)]);
for (const reply of ['<user@@example.test>', 'a@example.test\nReply-To: b@other.test']) {
  cases.push(['ambiguous reply ' + reply.replace('\n', ' '), from + 'Reply-To: ' + reply, r => {
    assert.equal(find(r, 'Reply-To').status, missing);
    assert.equal(find(r, 'Reply-To').scoreImpact, 0);
  }]);
}
cases.push(['folded and repeated relays', 'Received: FROM b.example.test ([192.0.2.2])\n BY c.example.test; now\nReceived: from a.example.test ([192.0.2.1]) by b.example.test; earlier', r => {
  assert.deepEqual(r.relayHops.map(h => h.ip), ['192.0.2.1', '192.0.2.2']);
  assert.equal(r.relayHops[1].byHost, 'c.example.test');
}]);
cases.push(['malformed relay and invalid IPv4', 'Received: notfrom fake.test [192.0.2.3]\nReceived: from a.test [999.0.0.1] by b.test; now', r => {
  assert.equal(find(r, 'Received').status, warn);
  assert.ok(!r.extractedIocs.some(i => i.startsWith('IP:')));
}]);

const messages = cases.map(([, fields]) => fields.replaceAll('\n', '\r\n') + '\r\n\r\nHello');
const input = messages.map(m => Buffer.from(m).toString('base64')).join('\n') + '\n';
const java = execFileSync('java', ['-cp', 'bin', 'test.HeaderReference'], { input, encoding: 'utf8' })
  .trim().split(/\r?\n/).map(line => JSON.parse(line));
assert.equal(java.length, cases.length);
cases.forEach(([name, , verify], i) => test(name, async () => {
  const client = JSON.parse(JSON.stringify(await window.ClientAnalyzer.analyze(messages[i])));
  const summary = r => r.headerFindings.map(h => [h.checkName, h.status, h.scoreImpact]);
  assert.deepEqual(summary(client), summary(java[i]));
  assert.deepEqual(client.relayHops, java[i].relayHops);
  assert.equal(client.headerScore, java[i].headerScore);
  verify(client);
  verify(java[i]);
}));
