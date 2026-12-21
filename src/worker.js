const J = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
const hex = n => [...crypto.getRandomValues(new Uint8Array(n))].map(b => b.toString(16).padStart(2, '0')).join('');
const num = (v, d) => { const n = parseInt(v); return isNaN(n) ? d : n; };
const PAGE_WAIT = 6000;
// common hosting / cloud networks (bypass tools usually run from these)
const DC = new Set([16509, 14618, 396982, 15169, 8075, 14061, 16276, 24940, 63949, 20473, 51167, 31898, 45102, 45090]);
const getRow = (env, t) => env.DB.prepare('SELECT * FROM abp_tokens WHERE token=?').bind(t).first();
const hostOf = s => { try { return new URL(s).hostname.toLowerCase(); } catch { return ''; } };
const list = v => (v || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
// how the visitor arrived: through the shortener (web or its Android app) or by pasting a copied link
function entryOk(env, r, self) {
  const mode = env.REFERER_MODE || 'any';
  if (mode === 'off') return true;
  const host = (r.ref || '').toLowerCase(), xrw = (r.xrw || '').toLowerCase(), ua = (r.ua || '').toLowerCase();
  const tgHost = host === 't.me' || host.endsWith('.t.me') || host === 'telegram.org' || host.endsWith('.telegram.org');
  const badRef = !host || host === self || tgHost;
  if (mode === 'strict') {
    const rl = list(env.ALLOWED_REFERERS), xl = list(env.ALLOW_XRW), ul = list(env.ALLOW_UA);
    if (rl.length || xl.length || ul.length)
      return (!badRef && rl.some(d => host === d || host.endsWith('.' + d))) || (!!xrw && xl.includes(xrw)) || ul.some(x => ua.includes(x));
  }
  return !badRef || (!!xrw && !xrw.startsWith('org.telegram'));
}
async function turnstile(env, token, ip) {
  const f = new FormData();
  f.append('secret', env.TURNSTILE_SECRET); f.append('response', token || ''); f.append('remoteip', ip);
  const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: f });
  return !!(await r.json()).success;
}

export default {
  async fetch(req, env) {
    const u = new URL(req.url), p = u.pathname, q = u.searchParams, now = Date.now();
    const ip = req.headers.get('cf-connecting-ip') || '', asn = (req.cf && req.cf.asn) || 0;
    const key = !!env.API_KEY && q.get('key') === env.API_KEY;
    const adm = !!env.ADMIN_PASS && req.headers.get('x-admin') === env.ADMIN_PASS;
    try {
      if (p === '/api/create') {
        if (!key) return J({ status: 'error', message: 'bad key' }, 401);
        const user = String(q.get('user') || '');
        if (user) {
          const b = await env.DB.prepare("SELECT COUNT(*) c FROM abp_tokens WHERE user_id=? AND status='bypass' AND created>?").bind(user, now - 86400000).first();
          if (b.c >= num(env.BAN_AFTER, 3)) return J({ status: 'banned' });
        }
        const token = hex(8), min = Math.max(5, num(q.get('min'), num(env.MIN_SECONDS, 30)));
        const max = Math.max(min + 30, num(q.get('max'), num(env.MAX_SECONDS, 600)));
        await env.DB.prepare('INSERT INTO abp_tokens(token,user_id,bot,min_s,max_s,created) VALUES(?,?,?,?,?,?)')
          .bind(token, user, String(q.get('bot') || '').replace('@', ''), min, max, now).run();
        return J({ status: 'success', token, url: u.origin + '/v/' + token });
      }
      if (p === '/api/open') {
        const r = await getRow(env, q.get('token') || '');
        if (!r) return J({ status: 'invalid' }, 404);
        if (r.status !== 'pending') return J({ status: r.status, bot: r.bot });
        if (now - r.created > r.max_s * 1000) return J({ status: 'expired' });
        if (!r.opened) await env.DB.prepare('UPDATE abp_tokens SET opened=? WHERE token=?').bind(now, r.token).run();
        return J({ status: 'ok', wait: PAGE_WAIT / 1000, site: env.TURNSTILE_SITE || '' });
      }
      if (p === '/api/claim' && req.method === 'POST') {
        const b = await req.json().catch(() => ({}));
        const r = await getRow(env, String(b.token || ''));
        if (!r) return J({ status: 'invalid' }, 404);
        if (r.status !== 'pending') return J({ status: r.status, bot: r.bot });
        const el = now - r.created;
        if (el > r.max_s * 1000) {
          await env.DB.prepare("UPDATE abp_tokens SET status='expired',claimed=? WHERE token=?").bind(now, r.token).run();
          return J({ status: 'expired' });
        }
        let why = '';
        if (env.BLOCK_DATACENTER !== '0' && (DC.has(asn) || (env.BLOCK_ASNS || '').split(',').map(s => s.trim()).includes(String(asn)))) why = 'datacenter';
        else if (env.BIND_IP !== '0' && r.ip && (env.BIND_IP === 'ip' ? r.ip !== ip : r.asn && r.asn !== asn)) why = 'network_changed';
        else if (!r.opened || now - r.opened < PAGE_WAIT - 500) why = 'page_too_fast';
        else if (el < r.min_s * 1000) why = 'too_fast';
        else if (!entryOk(env, r, u.hostname)) why = 'bad_entry';
        if (!why && env.TURNSTILE_SECRET && !(await turnstile(env, b.ts, ip))) return J({ status: 'retry' });
        await env.DB.prepare('UPDATE abp_tokens SET status=?,reason=?,claimed=? WHERE token=?')
          .bind(why ? 'bypass' : 'verified', why, now, r.token).run();
        return J({ status: why ? 'bypass' : 'verified', bot: r.bot });
      }
      if (p === '/api/check') {
        if (!key) return J({ status: 'error', message: 'bad key' }, 401);
        const t = q.get('token') || '', r = await getRow(env, t);
        if (!r) return J({ status: 'invalid' });
        if (r.user_id && r.user_id !== String(q.get('user') || '')) return J({ status: 'wrong_user' });
        if (r.status === 'verified') {
          await env.DB.prepare("UPDATE abp_tokens SET status='used' WHERE token=?").bind(t).run();
          return J({ status: 'verified' });
        }
        if (r.status === 'pending' && now - r.created > r.max_s * 1000) return J({ status: 'expired' });
        return J({ status: r.status, reason: r.reason || '' });
      }
      if (p === '/api/admin/data') {
        if (!adm) return J({ status: 'error' }, 401);
        const s = await env.DB.prepare("SELECT status, COALESCE(reason,'') reason, COUNT(*) c, ROUND(AVG((claimed-created)/1000.0),1) avg_sec FROM abp_tokens GROUP BY status, reason").all();
        const rc = await env.DB.prepare("SELECT created,user_id,status,COALESCE(reason,'') reason,ROUND((claimed-created)/1000.0,1) sec,COALESCE(ref,'') ref,COALESCE(xrw,'') xrw,COALESCE(sfs,'') sfs,SUBSTR(COALESCE(ua,''),1,70) ua,asn FROM abp_tokens ORDER BY created DESC LIMIT 50").all();
        return J({ status: 'success', stats: s.results, recent: rc.results });
      }
      const m = p.match(/^\/v\/([a-f0-9]{16})$/);
      if (m) {
        await env.DB.prepare('UPDATE abp_tokens SET ip=?,asn=?,ref=?,ua=?,xrw=?,sfs=? WHERE token=? AND ip IS NULL')
          .bind(ip, asn, hostOf(req.headers.get('referer') || ''), (req.headers.get('user-agent') || '').slice(0, 160),
            (req.headers.get('x-requested-with') || '').slice(0, 80), req.headers.get('sec-fetch-site') || '', m[1]).run();
        let r = await env.ASSETS.fetch(new Request(u.origin + '/verify', req));
        if (r.status >= 300 && r.status < 400 && r.headers.get('location'))
          r = await env.ASSETS.fetch(new Request(new URL(r.headers.get('location'), u.origin), req));
        return new Response(r.body, { status: r.status, headers: { 'content-type': 'text/html;charset=utf-8', 'cache-control': 'no-store' } });
      }
    } catch (e) { return J({ status: 'error', message: 'server error' }, 500); }
    return env.ASSETS.fetch(req);
  }
};
