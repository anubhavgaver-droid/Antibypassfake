const J = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
const hex = n => [...crypto.getRandomValues(new Uint8Array(n))].map(b => b.toString(16).padStart(2, '0')).join('');
const num = (v, d) => { const n = parseInt(v); return isNaN(n) ? d : n; };
const PAGE_WAIT = 6000;
const HOST_RE = /contabo|hetzner|ovh|digitalocean|linode|vultr|choopa|m247|leaseweb|scaleway|ionos|amazon|aws|microsoft|azure|oracle|alibaba|tencent|hosting|datacenter|data center|vps|colocation|quadranet|psychz|cloudcone|serverius|worldstream|hostinger|namecheap|godaddy|dedicated|server/i;
const BOT_UA = /headless|phantom|puppeteer|playwright|selenium|python|curl|wget|httpclient|java\/|go-http|node-fetch|axios|scrapy|bot|spider|crawler/i;
const tzn = s => String(s || '').replace('Asia/Calcutta', 'Asia/Kolkata');
const netOf = s => (s || '').includes(':') ? s.split(':').slice(0, 4).join(':') : (s || '').split('.').slice(0, 3).join('.');
// common hosting / cloud networks (bypass tools usually run from these)
const DC = new Set([16509, 14618, 396982, 15169, 8075, 14061, 16276, 24940, 63949, 20473, 51167, 31898, 45102, 45090]);
const getRow = (env, t) => env.DB.prepare('SELECT * FROM abp_tokens WHERE token=?').bind(t).first();
const hostOf = s => { try { return new URL(s).hostname.toLowerCase(); } catch { return ''; } };
function refOk(env, host) {
  const l = (env.ALLOWED_REFERERS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
  return !!host && l.some(a => host === a || host.endsWith('.' + a));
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
        if (!r.opened) await env.DB.prepare('UPDATE abp_tokens SET opened=?,ip=?,asn=?,ref=?,ua=? WHERE token=?')
          .bind(now, ip, asn, hostOf(q.get('ref') || ''), (req.headers.get('user-agent') || '').slice(0, 120), r.token).run();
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
        const sg = (b.sg && typeof b.sg === 'object') ? b.sg : {};
        const ua = req.headers.get('user-agent') || '', org = (req.cf && req.cf.asOrganization) || '';
        const hard = [], soft = []; let score = 0;
        const add = (n, s) => { soft.push(n); score += s; };
        // ---- hard checks: any one of these = bypass ----
        const extra = (env.BLOCK_ASNS || '').split(',').map(s => s.trim()).filter(Boolean);
        if (env.BLOCK_DATACENTER !== '0' && (DC.has(asn) || extra.includes(String(asn)) || HOST_RE.test(org))) hard.push('datacenter');
        if (BOT_UA.test(ua)) hard.push('bot_ua');
        if (sg.wd) hard.push('webdriver');
        if (!r.opened || now - r.opened < PAGE_WAIT - 500) hard.push('page_too_fast');
        else if (el < r.min_s * 1000) hard.push('too_fast');
        if (!(sg.tr && sg.ia > 0)) hard.push('no_human_input');
        const mode = env.REFERER_MODE || 'off';
        if (mode === 'strict' && !refOk(env, r.ref)) hard.push('no_referer');
        // ---- soft checks: points add up, fail at SCORE_FAIL (default 3) ----
        if (env.BIND_IP !== '0' && r.ip && netOf(r.ip) !== netOf(ip)) add('net_changed', 2);
        if (mode === 'score') { if (!r.ref) add('ref_empty', 2); else if (!refOk(env, r.ref)) add('ref_other', 3); }
        const ctz = req.cf && req.cf.timezone;
        if (ctz && sg.tz && tzn(ctz) !== tzn(sg.tz)) add('tz_mismatch', 1);
        if (/mobile|android|iphone/i.test(ua) && sg.tp === 0) add('no_touch', 2);
        if (sg.lg === 0) add('no_lang', 2);
        if (!(sg.sw * sg.sh > 0)) add('no_screen', 3);
        const bad = hard.length > 0 || score >= num(env.SCORE_FAIL, 3);
        if (!hard.length && env.TURNSTILE_SECRET && !(await turnstile(env, b.ts, ip))) return J({ status: 'retry' });
        const why = hard.concat(soft).join(',');
        await env.DB.prepare('UPDATE abp_tokens SET status=?,reason=?,claimed=? WHERE token=?')
          .bind(bad ? 'bypass' : 'verified', why, now, r.token).run();
        return J({ status: bad ? 'bypass' : 'verified', bot: r.bot });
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
        return J({ status: r.status });
      }
      if (p === '/api/admin/data') {
        if (!adm) return J({ status: 'error' }, 401);
        const s = await env.DB.prepare("SELECT status, COALESCE(reason,'') reason, COUNT(*) c, ROUND(AVG((claimed-created)/1000.0),1) avg_sec FROM abp_tokens GROUP BY status, reason").all();
        const rc = await env.DB.prepare("SELECT created,user_id,status,COALESCE(reason,'') reason,ROUND((claimed-created)/1000.0,1) sec,COALESCE(ref,'') ref,asn FROM abp_tokens ORDER BY created DESC LIMIT 50").all();
        return J({ status: 'success', stats: s.results, recent: rc.results });
      }
      const m = p.match(/^\/v\/([a-f0-9]{16})$/);
      if (m) {
        let r = await env.ASSETS.fetch(new Request(u.origin + '/verify', req));
        if (r.status >= 300 && r.status < 400 && r.headers.get('location'))
          r = await env.ASSETS.fetch(new Request(new URL(r.headers.get('location'), u.origin), req));
        return new Response(r.body, { status: r.status, headers: { 'content-type': 'text/html;charset=utf-8', 'cache-control': 'no-store' } });
      }
    } catch (e) { return J({ status: 'error', message: 'server error' }, 500); }
    return env.ASSETS.fetch(req);
  }
};
