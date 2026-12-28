import assert from 'node:assert/strict';
import { test } from 'node:test';

import { createCode, createVerifier, generateDeviceKey, memoryReplayStore, msUntilNextCode } from '../dist/index.js';
import { decode, encode } from '../dist/base64url.js';

const NOW = 1_800_000_000_000; // start of a 30-second window
const scope = 'test/gate';
const deviceId = 'phone-1';

function setup(extra = {}) {
  const key = generateDeviceKey();
  const keys = new Map([[deviceId, key.publicKey]]);
  let time = NOW;
  const verifier = createVerifier({
    scope, getPublicKey: (id) => keys.get(id), replayStore: memoryReplayStore(() => time), ...extra,
  });
  return {
    keys, key,
    code: (at = NOW, over = {}) => createCode({ scope, deviceId, secretKey: key.secretKey, ...over }, at),
    verify: (text, at = NOW) => { time = at; return verifier.verify(text, at); },
  };
}
const rejected = (reason) => ({ ok: false, reason });

test('accepts a fresh code', async () => {
  const s = setup();
  assert.deepEqual(await s.verify(s.code()), { ok: true, deviceId });
});

test('accepts a code once', async () => {
  const s = setup();
  await s.verify(s.code());
  assert.deepEqual(await s.verify(s.code()), rejected('already-used'));
  assert.deepEqual(await s.verify(` ${s.code()}\n`), rejected('already-used'));
  assert.equal((await s.verify(s.code(NOW + 30_000), NOW + 30_000)).ok, true);
});

test('accepts only one of many simultaneous scans', async () => {
  const s = setup();
  const results = await Promise.all(Array.from({ length: 20 }, () => s.verify(s.code())));
  assert.equal(results.filter((r) => r.ok).length, 1);
});

test('re-encoding the signature does not bypass the single-use check', async () => {
  const s = setup();
  const code = s.code();
  await s.verify(code);
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const changed = code.slice(0, -1) + alphabet[alphabet.indexOf(code.at(-1)) + 1];
  assert.deepEqual(Buffer.from(changed.split('.')[3], 'base64url'), Buffer.from(code.split('.')[3], 'base64url'));
  assert.deepEqual(await s.verify(changed), rejected('malformed'));
});

test('tolerance covers one window either side', async () => {
  for (const [offset, ok] of [[-60_000, false], [-30_000, true], [30_000, true], [60_000, false]]) {
    const s = setup();
    const r = await s.verify(s.code(NOW + offset));
    assert.deepEqual(r, ok ? { ok: true, deviceId } : rejected('expired'));
  }
});

test('a used code stays blocked for as long as it is valid', async () => {
  const s = setup();
  const early = s.code(NOW + 30_000);
  assert.equal((await s.verify(early, NOW)).ok, true);
  assert.deepEqual(await s.verify(early, NOW + 89_999), rejected('already-used'));
  assert.deepEqual(await s.verify(early, NOW + 90_000), rejected('expired'));
});

test('rejects unknown and revoked devices', async () => {
  const s = setup();
  s.keys.delete(deviceId);
  assert.deepEqual(await s.verify(s.code()), rejected('unknown-device'));
});

test('rejects another key, scope or window length', async () => {
  const s = setup();
  for (const over of [{ secretKey: generateDeviceKey().secretKey }, { scope: 'test/other' }]) {
    assert.deepEqual(await s.verify(s.code(NOW, over)), rejected('bad-signature'));
  }
  assert.deepEqual(await s.verify(s.code(NOW, { windowSeconds: 60 })), rejected('bad-signature'));
});

test('rejects a changed device or window', async () => {
  const s = setup();
  s.keys.set('phone-2', s.key.publicKey);
  const [v, id, w, sig] = s.code().split('.');
  assert.deepEqual(await s.verify([v, 'phone-2', w, sig].join('.')), rejected('bad-signature'));
  assert.deepEqual(await s.verify([v, id, Number(w) + 1, sig].join('.')), rejected('bad-signature'));
});

test('rejects malformed input without throwing', async () => {
  const s = setup();
  const [v, id, w, sig] = s.code().split('.');
  for (const text of ['', 'hello', 'a.b.c.d', `RQ2.${id}.${w}.${sig}`, `${v}.${id}.0${w}.${sig}`, `${v}.${id}.-1.${sig}`,
    `${v}.a b.${w}.${sig}`, `${s.code()}.x`, `${v}.${id}.${w}.${sig.slice(1)}`, 'x'.repeat(10_000), null, undefined, 42]) {
    assert.deepEqual(await s.verify(text), rejected('malformed'), String(text).slice(0, 40));
  }
});

test('reports setup mistakes early', async () => {
  const key = generateDeviceKey();
  assert.throws(() => createCode({ scope: '', deviceId, secretKey: key.secretKey }), TypeError);
  assert.throws(() => createCode({ scope: 'a\nb', deviceId, secretKey: key.secretKey }), TypeError);
  assert.throws(() => createCode({ scope, deviceId: 'a.b', secretKey: key.secretKey }), TypeError);
  assert.throws(() => createCode({ scope, deviceId, secretKey: 'nope' }), TypeError);
  assert.throws(() => createVerifier({ scope, getPublicKey: () => null, windowSeconds: 1 }), RangeError);
  assert.throws(() => createVerifier({ scope, getPublicKey: () => null, tolerance: -1 }), RangeError);
  assert.throws(() => generateDeviceKey(new Uint8Array(16)), RangeError);
  const s = setup({ getPublicKey: () => 'nope' });
  await assert.rejects(s.verify(s.code()), TypeError);
});

test('matches the RFC 8032 key test vector', () => {
  const secret = Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex');
  const expected = Buffer.from('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex');
  assert.equal(generateDeviceKey(secret).publicKey, expected.toString('base64url'));
});

test('base64url agrees with Buffer', () => {
  for (let n = 0; n < 70; n++) {
    const bytes = crypto.getRandomValues(new Uint8Array(n));
    assert.equal(encode(bytes), Buffer.from(bytes).toString('base64url'));
    assert.deepEqual(decode(encode(bytes), n), bytes);
  }
});

test('msUntilNextCode counts down', () => {
  assert.equal(msUntilNextCode(30, NOW), 30_000);
  assert.equal(msUntilNextCode(30, NOW + 29_999), 1);
});
