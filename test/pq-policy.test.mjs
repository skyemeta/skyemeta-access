// Post-quantum policy (State Attestation Spec, Check 6): by default a pass whose post-quantum
// signature is missing, refuted or unverifiable is refused; pqRequiredFrom: null turns the
// requirement off but a refuted signature still fails. Runs the real /v1/attest path against a
// local server that signs ES256 JWTs and ML-DSA-65 post-quantum signatures with test keys.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { Access, DEFAULT_PQ_REQUIRED_FROM } from '../build/index.js';

const WALLET = '0x1111111111111111111111111111111111111111';
const CONTRACT = '0x2222222222222222222222222222222222222222';
const b64 = (u8) => Buffer.from(u8).toString('base64url');
let server, baseUrl, es, pq, ecJwk;
let mode = 'intact'; // intact | absent | tampered

before(async () => {
  es = await generateKeyPair('ES256');
  pq = ml_dsa65.keygen();
  ecJwk = { ...(await exportJWK(es.publicKey)), kid: 'insumer-attest-v2', alg: 'ES256', use: 'sig' };
  const akp = { kty: 'AKP', alg: 'ML-DSA-65', kid: 'insumer-attest-pq1', pub: b64(pq.publicKey) };
  server = http.createServer(async (req, res) => {
    if (req.url.startsWith('/.well-known/jwks.json')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ keys: req.url.includes('nokey') ? [ecJwk] : [ecJwk, akp] }));
    }
    if (req.url === '/v1/attest' && req.method === 'POST') {
      let raw = ''; for await (const c of req) raw += c;
      const body = JSON.parse(raw);
      const jwt = await new SignJWT({ pass: true }).setProtectedHeader({ alg: 'ES256', kid: 'insumer-attest-v2' })
        .setIssuer('https://api.insumermodel.com').setSubject(body.wallet).setIssuedAt().setExpirationTime('5m').sign(es.privateKey);
      const [, payload] = jwt.split('.');
      const head = b64(Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', kid: 'insumer-attest-pq1', typ: 'JWT' })));
      const sig = ml_dsa65.sign(Buffer.from(`${head}.${payload}`, 'ascii'), pq.secretKey);
      if (mode === 'tampered') sig[10] ^= 1;
      const data = { jwt };
      if (mode !== 'absent') Object.assign(data, { pqJwt: `${head}.${payload}.${b64(sig)}`, pqKid: 'insumer-attest-pq1' });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, data }));
    }
    res.writeHead(404); res.end();
  });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});
after(() => new Promise((ok) => server.close(ok)));

function makeAccess(extra = {}, jwksSuffix = '') {
  return new Access({
    insumerApiKey: 'test-key',
    siweDomain: 'api.example.test',
    nonceStore: { setIfAbsent: () => true },
    cacheTtlMs: 0,
    attestRetryCount: 0,
    attestBaseUrl: baseUrl,
    jwksUrl: `${baseUrl}/.well-known/jwks.json${jwksSuffix}`,
    collections: { base: { address: CONTRACT, chain: 'base' } },
    ...extra,
  });
}
async function check(m, extra, suffix) {
  mode = m;
  const errs = []; const orig = console.error; console.error = (...a) => errs.push(a.join(' '));
  try { return { pass: await makeAccess(extra, suffix).hasValidPass('base', WALLET), errs }; } finally { console.error = orig; }
}

test('the default cutoff is the one the spec recommends', () => {
  assert.equal(DEFAULT_PQ_REQUIRED_FROM, '2026-09-01T00:00:00Z');
});

test('a verified post-quantum signature passes by default', async () => {
  assert.equal((await check('intact')).pass, true);
});

test('by default a response without pqJwt is refused, and the log names pqJwt', async () => {
  const r = await check('absent');
  assert.equal(r.pass, false);
  assert.ok(r.errs.some((e) => /pqJwt/.test(e) && !/companion/.test(e)), r.errs.join('\n'));
});

test('a tampered post-quantum signature is refused, with or without the requirement', async () => {
  assert.equal((await check('tampered')).pass, false);
  assert.equal((await check('tampered', { pqRequiredFrom: null })).pass, false);
});

test('an unresolvable post-quantum key is refused by default', async () => {
  assert.equal((await check('intact', {}, '?nokey')).pass, false);
});

test('pqRequiredFrom: null accepts a response without a post-quantum signature', async () => {
  assert.equal((await check('absent', { pqRequiredFrom: null })).pass, true);
});

test('an invalid cutoff is refused at construction', () => {
  assert.throws(() => makeAccess({ pqRequiredFrom: 'not a date' }), /pqRequiredFrom is not a valid date/);
});
