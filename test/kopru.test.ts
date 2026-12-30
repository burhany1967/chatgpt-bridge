import assert from 'node:assert/strict';
import { test } from 'node:test';
import { API, AUTH, Bridge, BridgeError, PLAN_SCOPE, REDIRECT, type Store } from '../src/kopru.ts';

const enc = (o: unknown): string => Buffer.from(JSON.stringify(o)).toString('base64url');
const kp = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']) as CryptoKeyPair;
const jwk = { ...(await crypto.subtle.exportKey('jwk', kp.publicKey)), kid: 'k1' };
const sse = (...e: object[]): Response => new Response(e.map((x) => `event: x\ndata: ${JSON.stringify(x)}\n\n`).join(''), { headers: { 'content-type': 'text/event-stream' } });
const OK = [{ type: 'response.output_text.delta', delta: 'Mer' }, { type: 'response.output_text.delta', delta: 'haba ş' }, { type: 'response.completed' }];

function setup(o: { scope?: string; aud?: string; nonce?: string; iss?: string; secret?: string } = {}) {
  const m = new Map<string, unknown>(), store: Store = { get: async (k) => structuredClone(m.get(k)) as never, put: async (k, v) => void m.set(k, structuredClone(v)), delete: async (k) => m.delete(k) };
  const z = { models: [{ slug: 'gizli', visibility: 'hide' }, { slug: 'gpt-x', display_name: 'GPT X', visibility: 'list' }, { slug: 'gpt-y', visibility: 'list' }] as any[], t: Date.now(), calls: [] as { u: string; b: any; a: string }[], n: 0, refresh: 'r0', nonce: '', used: new Set<string>(), answer: (): Response => sse(...OK), refreshFail: '', access401: false };
  const token = async (extra = {}) => { z.n++; z.refresh = 'r' + z.n; const h = enc({ alg: 'RS256', kid: 'k1' }), c = enc({ iss: o.iss ?? AUTH, aud: o.aud ?? 'oaiapp_1', sub: 'user-1', email: 'a@example.com', nonce: o.nonce ?? z.nonce, exp: Math.floor(z.t / 1000) + 3600 }), g = Buffer.from(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', kp.privateKey, Buffer.from(h + '.' + c))).toString('base64url'); return Response.json({ access_token: 'secret-access-' + z.n, refresh_token: 'secret-' + z.refresh, expires_in: 3600, scope: o.scope ?? `openid ${PLAN_SCOPE}`, ...extra, id_token: `${h}.${c}.${g}` }); };
  const f = async (u: string, i: RequestInit = {}): Promise<Response> => {
    assert.equal(i.redirect, 'manual'); const a = String((i.headers as any)?.authorization ?? ''), b = i.body instanceof URLSearchParams ? Object.fromEntries(i.body) : i.body ? JSON.parse(String(i.body)) : null; z.calls.push({ u, b, a });
    if (u.endsWith('/jwks.json')) return Response.json({ keys: [jwk] });
    if (u.endsWith('/openid-configuration')) return Response.json({ revocation_endpoint: AUTH + '/revoke' }); if (u === AUTH + '/revoke') return new Response('');
    if (u === AUTH + '/api/accounts/oauth/token') { if (b.grant_type === 'refresh_token') { if (z.refreshFail) return Response.json({ error: z.refreshFail }, { status: 400 }); assert.ok(!z.used.has(b.refresh_token), 'rotating token used twice'); z.used.add(b.refresh_token); await new Promise((r) => setTimeout(r, 5)); } return token(); }
    if (z.access401 && a === 'Bearer secret-access-1') return new Response('{}', { status: 401 });
    if (u === API + '/models') return Response.json({ models: z.models });
    if (u === API + '/responses') return z.answer(); throw new Error('unexpected ' + u);
  };
  const b = new Bridge(store, { secret: o.secret ?? 's'.repeat(40), appName: 'Test', fetch: f, now: () => z.t });
  const signIn = async (cb: Record<string, string> = {}) => { const u = new URL(await b.start()), q = u.searchParams; z.nonce = q.get('nonce')!; return { q, s: await b.finish(REDIRECT + '?' + new URLSearchParams({ code: 'c1', state: q.get('state')!, client_id: 'oaiapp_1', ...cb })) }; };
  return { b, z, m, store, signIn, f };
}
const code = (c: string) => (e: unknown): boolean => e instanceof BridgeError && e.code === c;

test('documented sign-in: parameters, exchange, encrypted storage, model list', async () => {
  const x = setup(), { q, s } = await x.signIn();
  assert.deepEqual([q.get('client_id'), q.get('redirect_uri'), q.get('response_type'), q.get('resource'), q.get('code_challenge_method'), q.get('agent_name_hint')], ['dynamic_agent_client', REDIRECT, 'code', API, 'S256', 'Test']);
  assert.match(q.get('ext_agent_host_id')!, /^urn:uuid:[\da-f-]{36}$/); assert.ok(q.get('scope')!.includes(PLAN_SCOPE) && q.get('scope')!.includes('offline_access'));
  const t = x.z.calls.find((c) => c.b?.grant_type === 'authorization_code')!.b; assert.equal(t.client_id, 'oaiapp_1'); assert.equal(t.redirect_uri, REDIRECT); assert.ok(t.code_verifier.length >= 43); assert.equal(t.client_secret, undefined);
  assert.deepEqual([s.connected, s.planUsage, s.model, s.auto, s.models.length], [true, true, '', true, 2]); assert.doesNotMatch(JSON.stringify([...x.m]) + JSON.stringify(s), /secret-/);
  const again = new URL(await x.b.start()).searchParams; assert.equal(again.get('client_id'), 'oaiapp_1'); assert.equal(again.get('agent_name_hint'), null); assert.ok(again.get('id_token_hint')); assert.equal(again.get('ext_agent_host_id'), q.get('ext_agent_host_id'));
});
test('rejects forged, replayed, foreign and declined callbacks', async () => {
  const x = setup(); await x.b.start(); await assert.rejects(x.b.finish('https://evil.example/auth/callback?code=1'), code('bad_callback')); await assert.rejects(x.b.finish(REDIRECT + '?code=1&state=wrong'), code('bad_state'));
  await assert.rejects(x.signIn({ client_id: 'dynamic_agent_client' }), code('incomplete')); await assert.rejects(x.b.finish(REDIRECT + '?code=1'), code('expired')); await assert.rejects(x.signIn({ error: 'access_denied' }), code('denied'));
  await x.b.start(); x.z.t += 11 * 60_000; await assert.rejects(x.b.finish(REDIRECT + '?code=1'), code('expired'));
  for (const o of [{ aud: 'other' }, { nonce: 'other' }, { iss: 'https://evil.example' }]) { const y = setup(o); await assert.rejects(y.signIn(), code('id_token')); assert.equal((await y.b.status()).connected, false); }
});
test('sign-in without plan permission never sends an AI request', async () => {
  const x = setup({ scope: 'openid profile email' }), { s } = await x.signIn(); assert.deepEqual([s.connected, s.planUsage], [true, false]); await assert.rejects(x.b.ask({ instructions: 'a', input: 'b' }, () => {}), code('no_plan')); assert.ok(!x.z.calls.some((c) => c.u.startsWith(API)));
});
test('request shape follows the preview limits; success only after response.completed', async () => {
  const x = setup(); await x.signIn(); const p: string[] = []; assert.equal(await x.b.ask({ instructions: 'Kısa yaz', input: 'Selam' }, (t) => p.push(t)), 'Merhaba ş'); assert.deepEqual(p, ['Mer', 'haba ş']);
  const r = x.z.calls.at(-1)!; assert.deepEqual(Object.keys(r.b).sort(), ['input', 'instructions', 'model', 'reasoning', 'store', 'stream']); assert.equal(r.b.store, false); assert.equal(r.b.stream, true); assert.equal(r.a, 'Bearer secret-access-1');
  x.z.answer = () => sse(OK[0]!); await assert.rejects(x.b.ask({ instructions: '', input: 'b' }, () => {}), code('incomplete')); await x.b.setModel('gpt-y'); x.z.answer = () => sse(...OK); await x.b.ask({ instructions: '', input: 'b' }, () => {}); assert.equal(x.z.calls.at(-1)!.b.model, 'gpt-y'); await assert.rejects(x.b.setModel('gizli'));
});
test('plan limits stop work and are never bypassed', async () => {
  const x = setup(); await x.signIn(); x.z.answer = () => sse(OK[0]!, { type: 'response.failed', response: { error: { code: 'subscription_sharing_usage_limit_exceeded' } } });
  const n = x.z.calls.length; await assert.rejects(x.b.ask({ instructions: '', input: 'b' }, () => {}), (e) => code('limit')(e) && (e as BridgeError).retryAt > x.z.t); assert.equal(x.z.calls.length, n + 1, 'no retry'); assert.ok(x.z.calls.every((c) => c.u.startsWith(AUTH) || c.u.startsWith(API)));
});
test('refresh is serialized, rotates, survives a 401 and ends cleanly', async () => {
  const x = setup(); await x.signIn(); x.z.t += 58 * 60_000; await Promise.all([1, 2, 3].map(() => x.b.ask({ instructions: '', input: 'b' }, () => {}))); assert.equal(x.z.used.size, 1); assert.equal(x.z.calls.at(-1)!.a, 'Bearer secret-access-2');
  const y = setup(); await y.signIn(); y.z.access401 = true; assert.equal(await y.b.ask({ instructions: '', input: 'b' }, () => {}), 'Merhaba ş'); assert.equal(y.z.used.size, 1); await y.b.keepAlive(); assert.equal(y.z.used.size, 2);
  y.z.refreshFail = 'invalid_grant'; await assert.rejects(y.b.keepAlive(), code('signed_out')); const s = await y.b.status(); assert.equal(s.connected, false); assert.match(s.problem, /Sign in again/);
  await x.b.signOut(); assert.equal(x.z.calls.at(-1)!.u, AUTH + '/revoke'); assert.equal((await x.b.status()).connected, false);
});
test('stored credentials are unreadable with another secret', async () => { const x = setup(); await x.signIn(); const o = new Bridge(x.store, { secret: 'z'.repeat(40), appName: 'T', fetch: x.f }); assert.equal((await o.status()).connected, false); assert.throws(() => new Bridge(x.store, { secret: 'short', appName: 'T' })); });
test('model and effort follow the level, only from what the account lists', async () => {
  const x = setup(); x.z.models = [{ slug: 'gpt-6.3-astra-pro', visibility: 'list' }, { slug: 'gpt-6.3-astra', visibility: 'list' }, { slug: 'gpt-6.2-sol', visibility: 'list', supported_reasoning_levels: [{ effort: 'low' }, { effort: 'high' }] }, { slug: 'gpt-6-luna', visibility: 'list' }]; await x.signIn();
  const ask = async (level: 'fast' | 'balanced' | 'strong', ek = {}) => { let m: any; await x.b.ask({ instructions: 'i', input: 'q', level, ...ek }, () => {}, (v) => { m = v; }); return [m.model, m.effort]; };
  assert.deepEqual(await ask('fast'), ['gpt-6-luna', 'low']); assert.deepEqual(await ask('strong'), ['gpt-6.3-astra', 'high']); assert.equal((await ask('balanced'))[0], 'gpt-6.2-sol'); assert.ok(['low', 'high'].includes((await ask('balanced'))[1]));
  await ask('fast', { history: [{ role: 'user', text: 'a' }, { role: 'assistant', text: 'b' }], attachments: [{ name: 'f.png', type: 'image/png', data: 'AA' }, { name: 'd.pdf', type: 'application/pdf', data: 'BB' }] });
  const b = x.z.calls.at(-1)!.b; assert.deepEqual(b.input.map((t: any) => t.role), ['user', 'assistant', 'user']); assert.deepEqual(b.input[2].content.map((c: any) => c.type), ['input_image', 'input_file', 'input_text']);
  await x.b.setModel('gpt-6-luna'); assert.equal((await ask('strong'))[0], 'gpt-6-luna'); await x.b.setModel(''); assert.equal((await ask('strong'))[0], 'gpt-6.3-astra');
});
test('refused effort or model is worked around without repeating a limit', async () => {
  const x = setup(); x.z.models = [{ slug: 'gpt-6.3-astra', visibility: 'list' }, { slug: 'gpt-6.2-sol', visibility: 'list' }]; await x.signIn();
  x.z.answer = () => x.z.calls.at(-1)!.b.reasoning ? Response.json({ error: { param: 'reasoning.effort', message: 'Unsupported' } }, { status: 400 }) : sse(...OK); let m: any; await x.b.ask({ instructions: '', input: 'q', level: 'strong' }, () => {}, (v) => { m = v; }); assert.deepEqual([m.model, m.effort], ['gpt-6.3-astra', '']);
  const n = x.z.calls.length; await x.b.ask({ instructions: '', input: 'q', level: 'strong' }, () => {}); assert.equal(x.z.calls.length, n + 1, 'remembered');
  x.z.answer = () => x.z.calls.at(-1)!.b.model === 'gpt-6.3-astra' ? Response.json({ error: { code: 'model_not_found' } }, { status: 404 }) : sse(...OK); await x.b.ask({ instructions: '', input: 'q', level: 'strong' }, () => {}, (v) => { m = v; }); assert.equal(m.model, 'gpt-6.2-sol');
});
