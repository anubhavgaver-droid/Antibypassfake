Anti-bypass PRO (Cloudflare Worker + D1) - separate project, does not touch LinkPro
1. Upload this folder to a NEW private GitHub repo.
2. D1 > your database > Console: run the 2 commands from schema.sql, one by one.
3. Edit wrangler.toml: API_KEY, ADMIN_PASS, MIN_SECONDS (and keep REFERER_MODE = "off" at first).
4. Cloudflare > Workers & Pages > Create > Import a repository > Deploy.
5. Add your custom domain to this Worker (Settings > Domains & Routes).
6. Admin panel: https://YOUR_DOMAIN/admin
7. After some real users passed, open the admin panel. If "Referrer" shows your shortener domain for verified users, set REFERER_MODE = "strict".
