/**
 * Sign in with ChatGPT → self-hosted, single-user bridge.
 * Implements the documented open-source flow (developers.openai.com/siwc/token-sharing-open-source).
 * Never uses an OpenAI API key and never falls back to paid billing.
 */
export const AUTH = 'https://auth.openai.com', API = 'https://api.openai.com/v1';
const AUTHORIZE = AUTH + '/api/accounts/authorize', TOKEN = AUTH + '/api/accounts/oauth/token', JWKS = AUTH + '/.well-known/jwks.json';
export const REDIRECT = 'http://127.0.0.1:1455/auth/callback', PLAN_SCOPE = 'chatgpt.tokens.use.direct';
const SCOPE = `openid profile email offline_access resource.invoke ${PLAN_SCOPE}`, MIN = 60_000;

export type Fetcher = (url: string, init?: RequestInit) => Promise<Response>;
export interface Store { get<T>(k: string): Promise<T | undefined>; put(k: string, v: unknown): Promise<void>; delete(k: string): Promise<unknown> }
export class BridgeError extends Error { readonly code: string; readonly retryAt: number; constructor(code: string, message: string, retryAt = 0) { super(message); this.code = code; this.retryAt = retryAt; } }
interface Pending { state: string; nonce: string; verifier: string; until: number }
interface Session { access: string; refresh: string; idToken: string; exp: number; earliest: number; scope: string; sub: string; email: string }
export type Level = 'fast' | 'balanced' | 'strong';
export interface Model { slug: string; name: string; /** Only when the account's model list says so. */ efforts?: string[] }
export interface Turn { role: 'user' | 'assistant'; text: string }
/** Images and PDFs, base64 encoded. */
export interface Attachment { name: string; type: string; data: string }
export interface Ask { instructions: string; input: string; history?: Turn[]; attachments?: Attachment[]; level?: Level; signal?: AbortSignal }
const EFFORT = ['none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max'];
export interface Status { connected: boolean; planUsage: boolean; email: string; model: string; /** The model is picked per request. */ auto: boolean; models: Model[]; problem: string }

const b64 = (b: ArrayBuffer | Uint8Array): string => btoa(String.fromCharCode(...new Uint8Array(b as ArrayBuffer))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = (s: string): Uint8Array<ArrayBuffer> => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const rnd = (n = 32): string => b64(crypto.getRandomValues(new Uint8Array(n)));
const text = (b: Uint8Array): string => new TextDecoder().decode(b), bytes = (s: string): Uint8Array<ArrayBuffer> => new TextEncoder().encode(s) as Uint8Array<ArrayBuffer>;

export class Bridge {
  readonly #s: Store; readonly #secret: string; readonly #app: string; readonly #fetch: Fetcher; readonly #now: () => number; #refreshing: Promise<Session> | undefined;
  constructor(store: Store, o: { secret: string; appName: string; fetch?: Fetcher; now?: () => number }) {
    if (o.secret.length < 32) throw new Error('BRIDGE_SECRET must be at least 32 characters.');
    this.#s = store; this.#secret = o.secret; this.#app = o.appName; this.#fetch = o.fetch ?? ((u, i) => fetch(u, i)); this.#now = o.now ?? Date.now;
  }
  /* ---- credentials at rest: AES-256-GCM ---- */
  async #key(): Promise<CryptoKey> { const k = await crypto.subtle.importKey('raw', bytes(this.#secret), 'HKDF', false, ['deriveKey']); return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: bytes('chatgpt-bridge'), info: bytes('session') }, k, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); }
  async #seal(v: unknown): Promise<string> { const iv = crypto.getRandomValues(new Uint8Array(12)); return b64(iv) + '.' + b64(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await this.#key(), bytes(JSON.stringify(v)))); }
  async #open<T>(k: string): Promise<T | undefined> { const s = await this.#s.get<string>(k); if (!s) return undefined; const [iv, d] = s.split('.'); try { return JSON.parse(text(new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv!) }, await this.#key(), unb64(d!))))) as T; } catch { return undefined; } }
  async #hostId(): Promise<string> { let h = await this.#s.get<string>('host'); if (!h) await this.#s.put('host', (h = 'urn:uuid:' + crypto.randomUUID())); return h; }

  /* ---- sign-in ---- */
  async start(): Promise<string> {
    const p: Pending = { state: rnd(), nonce: rnd(), verifier: rnd(48), until: this.#now() + 10 * MIN }, id = await this.#s.get<string>('client'), old = await this.#open<Session>('session');
    await this.#s.put('pending', await this.#seal(p));
    const q: Record<string, string> = { client_id: id ?? 'dynamic_agent_client', ext_agent_host_id: await this.#hostId(), response_type: 'code', redirect_uri: REDIRECT, scope: SCOPE, resource: API, state: p.state, nonce: p.nonce, code_challenge_method: 'S256', code_challenge: b64(await crypto.subtle.digest('SHA-256', bytes(p.verifier))) };
    if (!id) q.agent_name_hint = this.#app; else if (old?.idToken) q.id_token_hint = old.idToken;
    return AUTHORIZE + '?' + new URLSearchParams(q);
  }
  /** `callback` is the full loopback address the browser was sent to. The code in it is single-use and useless without the PKCE verifier kept here. */
  async finish(callback: string): Promise<Status> {
    const p = await this.#open<Pending>('pending'); if (!p || p.until < this.#now()) throw new BridgeError('expired', 'The sign-in attempt expired. Start again.');
    let u: URL; try { u = new URL(callback.trim()); } catch { throw new BridgeError('bad_callback', 'Paste the full address from the address bar.'); }
    if (u.origin + u.pathname !== REDIRECT) throw new BridgeError('bad_callback', 'This is not the callback address.');
    const q = u.searchParams; if (q.get('state') !== p.state) throw new BridgeError('bad_state', 'This address belongs to another sign-in attempt. Start again.');
    await this.#s.delete('pending');
    if (q.get('error')) throw new BridgeError(q.get('error') === 'access_denied' ? 'denied' : 'oauth', q.get('error') === 'access_denied' ? 'Permission was declined.' : 'Sign-in failed.');
    const saved = await this.#s.get<string>('client'), given = q.get('client_id') ?? undefined; if (saved && given && saved !== given) throw new BridgeError('client_mismatch', 'A different client was returned.');
    const id = saved ?? given; if (!id || id === 'dynamic_agent_client' || !q.get('code')) throw new BridgeError('incomplete', 'Registration was not completed.');
    await this.#s.put('client', id); // saved before the exchange so that a retry can reuse it
    const t = await this.#token({ grant_type: 'authorization_code', client_id: id, code: q.get('code')!, code_verifier: p.verifier, redirect_uri: REDIRECT, resource: API });
    const c = await this.#verify(String(t.id_token ?? ''), id, p.nonce), s = this.#session(t, { idToken: String(t.id_token), sub: String(c.sub), email: String(c.email ?? '') });
    await this.#s.put('session', await this.#seal(s)); await this.#s.delete('problem'); await this.#s.delete('models');
    if (this.#plan(s)) try { await this.models(true); } catch (e) { await this.#s.put('problem', e instanceof BridgeError ? e.message : 'Models could not be listed.'); }
    return this.status();
  }
  async #token(f: Record<string, string>): Promise<any> {
    const r = await this.#fetch(TOKEN, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' }, body: new URLSearchParams(f), signal: AbortSignal.timeout(20_000) }).catch(() => { throw new BridgeError('network', 'OpenAI could not be reached.'); });
    const g: any = await r.json().catch(() => ({})); if (r.ok && g.access_token) return g;
    const e = String(g?.error?.code ?? g?.error ?? r.status); if (r.status >= 500 || r.status === 429) throw new BridgeError('network', 'OpenAI sign-in is temporarily unavailable.'); throw new BridgeError('grant', `OpenAI rejected the sign-in (${/^[\w.-]{1,60}$/.test(e) ? e : r.status}).`);
  }
  #session(t: any, i: Pick<Session, 'idToken' | 'sub' | 'email'>, old?: Session): Session { return { ...i, access: String(t.access_token), refresh: String(t.refresh_token ?? old?.refresh ?? ''), exp: this.#now() + (Number(t.expires_in) || 3600) * 1000, earliest: Number(t.earliest_refresh_at) ? Number(t.earliest_refresh_at) * 1000 : 0, scope: String(t.scope ?? old?.scope ?? '') }; }
  #plan(s: Session | undefined): boolean { return !!s && s.scope.split(' ').includes(PLAN_SCOPE); }
  async #verify(jwt: string, aud: string, nonce: string): Promise<any> {
    const bad = () => new BridgeError('id_token', 'The identity returned by OpenAI could not be verified.'), [h, b, g] = jwt.split('.'); if (!h || !b || !g) throw bad();
    let head: any, c: any; try { head = JSON.parse(text(unb64(h))); c = JSON.parse(text(unb64(b))); } catch { throw bad(); }
    const alg = ({ RS256: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, ES256: { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } } as Record<string, any>)[head.alg]; if (!alg) throw bad();
    const r = await this.#fetch(JWKS, { redirect: 'manual', signal: AbortSignal.timeout(15_000) }).catch(() => undefined), k = r?.ok ? ((await r.json()) as any).keys?.find((x: any) => x.kid === head.kid) : undefined; if (!k) throw bad();
    const ok = await crypto.subtle.verify(alg, await crypto.subtle.importKey('jwk', k, alg, false, ['verify']), unb64(g), bytes(h + '.' + b)), a = Array.isArray(c.aud) ? c.aud : [c.aud];
    if (!ok || c.iss !== AUTH || !a.includes(aud) || c.nonce !== nonce || !(c.exp * 1000 > this.#now()) || !c.sub) throw bad(); return c;
  }
  /* ---- session ---- */
  /** Refreshes are serialized: the refresh token rotates and must never be used twice. */
  async #live(force = false): Promise<Session> {
    if (this.#refreshing) return this.#refreshing;
    const s = await this.#open<Session>('session'); if (!s) throw new BridgeError('signed_out', 'ChatGPT is not connected.');
    if (!this.#plan(s)) throw new BridgeError('no_plan', 'Plan usage was not allowed for this app.');
    if (!force && s.exp - this.#now() > 5 * MIN) return s; if (!force && s.exp > this.#now() + 30_000 && s.earliest > this.#now()) return s;
    return (this.#refreshing ??= this.#renew(s).finally(() => { this.#refreshing = undefined; }));
  }
  async #renew(s: Session): Promise<Session> {
    const id = (await this.#s.get<string>('client'))!; let t: any;
    try { t = await this.#token({ grant_type: 'refresh_token', client_id: id, refresh_token: s.refresh, resource: API }); }
    catch (e) { if (e instanceof BridgeError && e.code === 'grant') { await this.#s.put('problem', 'The ChatGPT session ended. Sign in again.'); await this.#s.delete('session'); throw new BridgeError('signed_out', 'The ChatGPT session ended. Sign in again.'); } throw e; }
    const n = this.#session(t, { idToken: s.idToken, sub: s.sub, email: s.email }, s); await this.#s.put('session', await this.#seal(n)); return n;
  }
  /** Call at least every few weeks: an unused refresh token expires after 30 days. */
  async keepAlive(): Promise<void> { if (await this.#s.get('session')) await this.#live(true); }
  /** The list is account specific. It is refreshed at most once a day; a stale list is kept if the refresh fails. */
  async models(fresh = false): Promise<Model[]> {
    const c = await this.#s.get<Model[]>('models'), at = (await this.#s.get<number>('modelsAt')) ?? 0; if (c && !fresh && this.#now() - at < 24 * 60 * MIN) return c;
    try {
      const r = await this.#call('/models', { method: 'GET' }); if (!r.ok) throw await this.#error(r);
      const g: any = await r.json().catch(() => ({})), l = (Array.isArray(g.models) ? g.models : []).filter((m: any) => m?.visibility === 'list' && typeof m.slug === 'string').map((m: any): Model => {
        const e = (Array.isArray(m.supported_reasoning_levels) ? m.supported_reasoning_levels : []).map((x: any) => String(x?.effort ?? x)).filter((x: string) => EFFORT.includes(x));
        return { slug: m.slug, name: String(m.display_name ?? m.slug), ...(e.length ? { efforts: e } : {}) }; });
      await this.#s.put('models', l); await this.#s.put('modelsAt', this.#now()); return l;
    } catch (e) { if (c?.length && !fresh) return c; throw e; }
  }
  /** Level → model and effort. Only models the account lists and effort values the Responses API documents. */
  async choose(level: Level, not: readonly string[] = []): Promise<{ model: Model; effort: string }> {
    const l = (await this.models()).filter((m) => !not.includes(m.slug)), sel = await this.#s.get<string>('model'), fixed = l.find((m) => m.slug === sel), cls = (m: Model): Level => { const n = m.slug + ' ' + m.name; return /luna|mini|nano|instant|flash|lite/i.test(n) ? 'fast' : /astra|thinking|max/i.test(n) ? 'strong' : 'balanced'; };
    const order: Level[] = level === 'fast' ? ['fast', 'balanced', 'strong'] : level === 'strong' ? ['strong', 'balanced', 'fast'] : ['balanced', 'strong', 'fast'], usable = l.filter((m) => !/\bpro\b/i.test(m.slug + ' ' + m.name));
    const model = fixed ?? order.map((c) => usable.find((m) => cls(m) === c)).find(Boolean) ?? l[0]; if (!model) throw new BridgeError('request', 'No model is available for this account.');
    const want = { fast: 'low', balanced: 'medium', strong: 'high' }[level]; if (await this.#s.get('noEffort:' + model.slug)) return { model, effort: '' };
    if (!model.efforts || model.efforts.includes(want)) return { model, effort: want };
    const w = EFFORT.indexOf(want); return { model, effort: [...model.efforts].sort((a, b) => Math.abs(EFFORT.indexOf(a) - w) - Math.abs(EFFORT.indexOf(b) - w))[0]! };
  }
  async #call(path: string, i: RequestInit): Promise<Response> {
    const go = async (s: Session) => this.#fetch(API + path, { ...i, redirect: 'manual', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + s.access } }).catch((e) => { i.signal?.throwIfAborted(); throw e instanceof BridgeError ? e : new BridgeError('network', 'OpenAI could not be reached.'); });
    const r = await go(await this.#live()); if (r.status !== 401) return r; await r.body?.cancel(); return go(await this.#live(true));
  }
  async #error(r: Response): Promise<BridgeError> { const g: any = await r.json().catch(() => ({})), ra = Number(r.headers.get('retry-after')); return this.#map(String(g?.error?.code ?? ''), r.status, ra > 0 ? ra * 1000 : 0); }
  #map(code: string, status: number, wait = 0): BridgeError {
    if (code === 'subscription_sharing_usage_limit_exceeded' || status === 429 || status === 402) return new BridgeError('limit', 'The ChatGPT plan limit for this app is reached.', this.#now() + (wait || 60 * MIN));
    if (code === 'subscription_sharing_usage_unavailable') return new BridgeError('limit', 'ChatGPT plan usage is temporarily unavailable.', this.#now() + (wait || 10 * MIN));
    if (status === 401 || status === 403) return new BridgeError('forbidden', `OpenAI refused the request (${status}${/^[\w.-]{1,60}$/.test(code) ? ', ' + code : ''}).`);
    return new BridgeError(status >= 500 || status === 0 ? 'network' : 'request', `OpenAI could not complete the request (${/^[\w.-]{1,60}$/.test(code) ? code : status}).`);
  }
  /** An empty slug means automatic. */
  async setModel(slug: string): Promise<Status> { if (!slug) { await this.#s.delete('model'); return this.status(); } if (!(await this.models()).some((m) => m.slug === slug)) throw new BridgeError('request', 'Unknown model.'); await this.#s.put('model', slug); return this.status(); }
  async status(): Promise<Status> {
    const s = await this.#open<Session>('session'), m = (await this.#s.get<Status['models']>('models')) ?? [], sel = await this.#s.get<string>('model');
    return { connected: !!s, planUsage: this.#plan(s), email: s?.email ?? '', model: m.find((x) => x.slug === sel)?.slug ?? '', auto: !m.some((x) => x.slug === sel), models: m, problem: (await this.#s.get<string>('problem')) ?? '' };
  }
  /** Streams plain text. Resolves only if OpenAI reported `response.completed`. */
  async ask(i: Ask, onText: (t: string) => void, onModel: (m: { model: string; name: string; effort: string }) => void = () => {}): Promise<string> {
    const files = (i.attachments ?? []).map((a) => a.type.startsWith('image/') ? { type: 'input_image', image_url: `data:${a.type};base64,${a.data}` } : { type: 'input_file', filename: a.name, file_data: `data:${a.type};base64,${a.data}` });
    const input = [...(i.history ?? []).map((t) => ({ role: t.role, content: t.text })), { type: 'message', role: 'user', content: [...files, { type: 'input_text', text: i.input }] }];
    const go = async (c: { model: Model; effort: string }): Promise<Response> => this.#call('/responses', { method: 'POST', ...(i.signal ? { signal: i.signal } : {}), body: JSON.stringify({ model: c.model.slug, instructions: i.instructions, input, store: false, stream: true, ...(c.effort ? { reasoning: { effort: c.effort } } : {}) }) });
    let c = await this.choose(i.level ?? 'balanced'), r = await go(c);
    // The plan-usage docs do not list `reasoning` either way: if it is refused, remember that and go on without it.
    if (r.status === 400 && c.effort) { const e: any = await r.clone().json().catch(() => ({})); if (/reasoning|effort/i.test(`${e?.error?.param} ${e?.error?.message}`)) { await r.body?.cancel(); await this.#s.put('noEffort:' + c.model.slug, true); c = { ...c, effort: '' }; r = await go(c); } }
    // A listed model can still be refused. One other listed model is tried, never a paid route.
    if ((r.status === 400 || r.status === 404) && /model/i.test(String(((await r.clone().json().catch(() => ({}))) as any)?.error?.param ?? '') + String(((await r.clone().json().catch(() => ({}))) as any)?.error?.code ?? ''))) { const o = await this.choose(i.level ?? 'balanced', [c.model.slug]).catch(() => undefined); if (o) { await r.body?.cancel(); c = o; r = await go(c); } }
    if (!r.ok || !r.body) throw await this.#error(r);
    onModel({ model: c.model.slug, name: c.model.name, effort: c.effort });
    let out = '', buf = '', done = false; const d = new TextDecoder(), rd = r.body.getReader();
    try {
      for (;;) {
        const x = await rd.read(); buf += x.done ? d.decode() + '\n' : d.decode(x.value, { stream: true }); const l = buf.split(/\r?\n/); buf = l.pop()!;
        for (const s of l) { if (!s.startsWith('data:')) continue; let e: any; try { e = JSON.parse(s.slice(5)); } catch { continue; }
          if (e.type === 'response.output_text.delta' && typeof e.delta === 'string') { out += e.delta; onText(e.delta); }
          else if (e.type === 'response.completed') done = true;
          else if (e.type === 'response.failed' || e.type === 'error') throw this.#map(String(e.response?.error?.code ?? e.code ?? ''), 0); }
        if (x.done || done) break;
      }
    } finally { rd.cancel().catch(() => {}); }
    if (!done) throw new BridgeError('incomplete', 'The answer was cut off.'); return out;
  }
  async signOut(): Promise<void> {
    const s = await this.#open<Session>('session'), id = await this.#s.get<string>('client'); await this.#s.delete('session'); await this.#s.delete('models'); await this.#s.delete('problem');
    if (!s || !id) return; const c = await this.#fetch(AUTH + '/.well-known/openid-configuration', { redirect: 'manual' }).then((r) => r.json() as any).catch(() => undefined), u = String(c?.revocation_endpoint ?? '');
    if (u.startsWith(AUTH + '/')) await this.#fetch(u, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ token: s.refresh, token_type_hint: 'refresh_token', client_id: id }) }).then((r) => r.body?.cancel()).catch(() => {});
  }
}
