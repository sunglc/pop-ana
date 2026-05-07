# PopcornAI Analytics

Internal read-only analytics dashboard for PopcornAI.

## Security Rules

- Do not commit database URLs, `.env` files, screenshots, reports, raw prompt exports, or user data.
- Use a read-only Postgres account for `ANALYTICS_DATABASE_URL`.
- In production, set `ANALYTICS_BASIC_AUTH_USER` and `ANALYTICS_BASIC_AUTH_PASSWORD`.
- Keep the dashboard behind Nginx Basic Auth, Cloudflare Access, VPN, or another internal access layer.

## Environment Variables

Create a `.env` file on the VPS only. Do not commit it.

```bash
ANALYTICS_DATABASE_URL="<readonly Postgres connection URL>"
ANALYTICS_BASIC_AUTH_USER="your-admin-user"
ANALYTICS_BASIC_AUTH_PASSWORD="use-a-long-random-password"
PORT=8789
NODE_ENV=production
```

## VPS Deployment

```bash
git clone https://github.com/sunglc/pop-ana.git
cd pop-ana
npm install
npm run build
```

Start with PM2:

```bash
npm install -g pm2
ANALYTICS_DATABASE_URL="<readonly Postgres connection URL>" \
ANALYTICS_BASIC_AUTH_USER="your-admin-user" \
ANALYTICS_BASIC_AUTH_PASSWORD="use-a-long-random-password" \
PORT=8789 \
NODE_ENV=production \
pm2 start ecosystem.config.cjs

pm2 save
pm2 status
```

Or run directly:

```bash
ANALYTICS_DATABASE_URL="<readonly Postgres connection URL>" \
ANALYTICS_BASIC_AUTH_USER="your-admin-user" \
ANALYTICS_BASIC_AUTH_PASSWORD="use-a-long-random-password" \
PORT=8789 \
NODE_ENV=production \
npm start
```

## Nginx Reverse Proxy

Example:

```nginx
server {
  server_name analytics.popcornai.art;

  location / {
    proxy_pass http://127.0.0.1:8789;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
  }
}
```

Add HTTPS with Certbot:

```bash
sudo certbot --nginx -d analytics.popcornai.art
```

## Local Development

```bash
npm install
ANALYTICS_DATABASE_URL="<readonly Postgres connection URL>" npm run dev
```

Open:

```text
http://localhost:8789
```
