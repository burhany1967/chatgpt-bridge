import { DurableObject } from 'cloudflare:workers';
import { Bridge, BridgeError, type Attachment, type Level, type Turn } from './kopru.ts';

export interface Env { SESSION: DurableObjectNamespace<Session>; BRIDGE_SECRET: string; APP_NAME: string }
const json = (v: unknown, status = 200): Response => Response.json(v, { status, headers: { 'cache-control': 'no-store' } });

/** One object, one ChatGPT account. Serializes token refreshes. */
export class Session extends DurableObject<Env> {
  readonly #b: Bridge;
  constructor(ctx: DurableObjectState, env: Env) { super(ctx, env); this.#b = new Bridge(ctx.storage as never, { secret: env.BRIDGE_SECRET, appName: env.APP_NAME }); }
  async #plan(): Promise<void> { await this.ctx.storage.setAlarm(Date.now() + 7 * 86400_000); }
  override async alarm(): Promise<void> { try { await this.#b.keepAlive(); await this.#b.models(true); } catch (e) { console.warn('[keepalive]', e instanceof BridgeError ? e.code : 'error'); } if ((await this.#b.status()).connected) await this.#plan(); }
  override async fetch(r: Request): Promise<Response> {
    const p = new URL(r.url).pathname;
    try {
      if (r.method === 'GET' && p === '/status') return json(await this.#b.status());
      if (r.method !== 'POST') return json({ error: 'not_found' }, 404);
      const g = (await r.json().catch(() => ({}))) as Record<string, unknown>;
      if (p === '/start') return json({ url: await this.#b.start() });
      if (p === '/finish') { const s = await this.#b.finish(String(g.callback ?? '')); await this.#plan(); return json(s); }
      if (p === '/model') return json(await this.#b.setModel(String(g.model ?? '')));
      if (p === '/sign-out') { await this.#b.signOut(); await this.ctx.storage.deleteAlarm(); return json(await this.#b.status()); }
      if (p === '/ask') return this.#ask(g, r.signal);
      return json({ error: 'not_found' }, 404);
    } catch (e) { return this.#fail(e); }
  }
  #fail(e: unknown): Response { if (e instanceof BridgeError) return json({ error: e.code, message: e.message, retryAt: e.retryAt }, 502); console.error('[bridge]', e instanceof Error ? e.name : 'error'); return json({ error: 'internal', message: 'Unexpected error.' }, 500); }
  /** NDJSON: {"model","name","effort"}, {"t":"text"}… then {"done":true} or {"error":…}. */
  #ask(g: Record<string, unknown>, signal: AbortSignal): Response {
    let used = '-';
    const { readable, writable } = new TransformStream<Uint8Array, Uint8Array>(), w = writable.getWriter(), e = new TextEncoder(), ac = new AbortController(), t0 = Date.now(), timer = setTimeout(() => ac.abort(new Error('timeout')), 170_000), log = (k: string) => console.log('[ask]', k, used, Date.now() - t0, 'ms'), yaz = (o: unknown) => w.write(e.encode(JSON.stringify(o) + '\n')).catch(() => {});
    this.ctx.waitUntil(this.#b.ask({ instructions: String(g.instructions ?? ''), input: String(g.input ?? ''), level: (['fast', 'balanced', 'strong'] as const).find((x) => x === g.level) ?? ('balanced' as Level), ...(Array.isArray(g.history) ? { history: g.history as Turn[] } : {}), ...(Array.isArray(g.attachments) ? { attachments: g.attachments as Attachment[] } : {}), signal: AbortSignal.any([signal, ac.signal]) }, (t) => { void yaz({ t }); }, (m) => { used = m.model + (m.effort ? '/' + m.effort : ''); void yaz(m); })
      .then(() => { log('ok'); return yaz({ done: true }); }, (h) => { log(h instanceof BridgeError ? h.code : 'interrupted'); return yaz(h instanceof BridgeError ? { error: h.code, message: h.message, retryAt: h.retryAt } : { error: 'network', message: 'The request was interrupted.' }); }).finally(() => { clearTimeout(timer); return w.close().catch(() => {}); }));
    return new Response(readable, { headers: { 'content-type': 'application/x-ndjson', 'cache-control': 'no-store' } });
  }
}
/** Reachable only through a service binding: `workers_dev` is off and there is no route. */
export default { fetch: (r: Request, env: Env): Promise<Response> => env.SESSION.get(env.SESSION.idFromName('owner')).fetch(r) };
