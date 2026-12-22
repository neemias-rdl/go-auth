# Deployment

`docker-compose.yml` runs the whole stack: Caddy in front, the web client, two app instances, and Postgres. The client is built from `../go-auth-client`, so clone that repository next to this one.

| Service        | Image                   | Published ports        | Role                                                   |
| -------------- | ----------------------- | ---------------------- | ------------------------------------------------------ |
| `caddy`        | `caddy:2`               | 80, 443 (TCP and UDP)  | HTTPS, load balancing, health checks, security headers |
| `web`          | built from `../go-auth-client` | none            | HTML pages; the only caller of the API                 |
| `app1`, `app2` | built from `Dockerfile` | none                   | The Go server, two identical copies                    |
| `postgres`     | `postgres:17`           | 5432 (for development) | Users, sessions, migrations                            |
| `mailpit`      | `axllent/mailpit:v1.21` | 127.0.0.1:8025, 1025   | Local SMTP inbox; only with `--profile mail`           |

## Running the stack

```bash
cp .env.example .env
openssl rand -base64 32   # paste as TOKEN_PEPPER in .env
docker-compose up -d --build --wait
```

The app instances apply migrations on startup.

```bash
docker-compose ps
```

Open `https://localhost` for the web client. The API isn't public, so its endpoints, such as `/auth/me`, aren't available there. To call the API with curl, run the app with `go run` (see [development.md](development.md#run)).

Follow the app logs with `docker-compose logs -f app1 app2`, and Caddy's JSON access log with `docker-compose logs -f caddy`.

To ship a new version without downtime, rebuild and restart one instance at a time. Caddy routes around the one that's restarting:

```bash
docker-compose up -d --build --no-deps app1
sleep 10
docker-compose up -d --no-deps app2
```

The wait matters: Caddy needs up to 10 seconds to send requests to `app1` again. If `app2` stops before that, no instance is available and requests fail.

## Email

The app sends verification emails through SMTP when `SMTP_HOST` is set, and only logs them otherwise (see [development.md](development.md#email)). Compose passes `APP_BASE_URL`, `VERIFICATION_TTL` and the `SMTP_*` variables from `.env` to both instances. `APP_BASE_URL` defaults to `https://localhost` here; set it to the public address users open, such as `https://auth.example.com`, since verification links are built from it.

For production, set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD` and `SMTP_FROM` to your provider's values and keep `SMTP_REQUIRE_TLS=true`. Leaving `SMTP_HOST` empty in production writes every verification link, token included, to the logs.

To catch emails locally, start Mailpit and point the app at it in `.env`:

```bash
docker-compose --profile mail up -d mailpit
```

```
SMTP_HOST=mailpit
SMTP_PORT=1025
SMTP_REQUIRE_TLS=false
SMTP_FROM=Go Auth <no-reply@localhost>
```

Use `SMTP_HOST=localhost` instead when running the app with `go run`. Open the inbox at http://localhost:8025.

## The app image

`Dockerfile` builds a static binary (`CGO_ENABLED=0 -trimpath -ldflags="-s -w"`) and copies it into `gcr.io/distroless/static-debian12:nonroot`. The final image contains only `/go-auth`, runs as `nonroot`, and has no shell. `.dockerignore` keeps `.env`, `.git` and the docs out of the build, so secrets never end up in the image. Settings come from the `environment:` section in Compose.

## Load balancing

`Caddyfile` defines two sites. The public one, `https://localhost`, sends everything to `web:3000`. The internal one, `http://caddy:8081`, sends requests round robin to `app1:8080` and `app2:8080`, and `web` uses it to call the API. Inside the Compose network, service names resolve to the containers' addresses.

- **Active health checks:** every 5 seconds Caddy calls `GET /healthz` on each instance. One that doesn't answer `200` within 2 seconds gets no traffic until it passes again. `/healthz` pings Postgres, so an instance that lost its database is removed too.
- **Passive health checks:** after 3 failures within 5 seconds (no connection, or a `502`, `503` or `504` response), an instance is taken out until those failures are more than 5 seconds old.
- **Retries:** if the chosen instance can't be reached, Caddy tries another every 250 ms for up to 5 seconds before answering `502`.

No sticky sessions are needed. The app keeps no state in memory: sessions, users and rate limit counters live in Postgres, so a cookie issued by `app1` works on `app2`. Every instance runs the hourly cleanup of sessions and rate limit counters; the deletes are idempotent, so overlapping runs are harmless.

Both sites limit request bodies to 64 KB. The public one also adds `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`, and removes the `Server` and `Via` headers. It adds `Strict-Transport-Security` for real domains only: on `localhost`, that header would make some browsers force HTTPS on every other local project too.

Port 8081 is plain HTTP and must never be published: nothing outside the network should reach the API. It trusts `X-Forwarded-For` from the subnet, so the client address that a container passes on is kept.

After editing `Caddyfile`, run `docker-compose restart caddy`. `caddy reload` doesn't work here: Docker mounts the single file by inode, and editors replace the file on save, so the container would keep reading the old copy.

## HTTPS and certificates

The site address comes from `SITE_ADDRESS` and defaults to `localhost`.

- **`localhost`:** Caddy issues a certificate from its own local certificate authority, kept in the `caddy_data` volume. Clients don't trust that authority yet, so plain `curl https://localhost` fails.
- **A real domain:** set `SITE_ADDRESS=auth.example.com` in `.env`, point the domain's DNS at the server, and open ports 80 and 443. Caddy gets and renews a Let's Encrypt certificate automatically. The Caddyfile doesn't change.

To trust the local authority, copy its root certificate out of the container once:

```bash
docker-compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./caddy-root.crt
```

Then either pass it to curl with `--cacert caddy-root.crt`, or trust it on macOS for browsers too:

```bash
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain caddy-root.crt
```

For a quick check, `curl -k` skips verification entirely; never use it against a real server. Don't fall back to plain HTTP: behind Caddy the cookie is `__Host-session` with `Secure`, and clients won't send it over `http://`.

## Client IP behind the proxy

Requests pass through Caddy, `web` and Caddy again. Every connection the app sees comes from Caddy, so the request's own address is always Caddy's. Proxies report the original client in `X-Forwarded-For`, each one appending the address it received the request from:

```
X-Forwarded-For: <client>, <proxy1>, <proxy2>
```

A client can also send that header itself with any value. `middleware.ClientIP` handles this:

1. If the connection doesn't come from an address in `TRUSTED_PROXIES`, it uses the connection's address and ignores the header.
2. Otherwise it walks `X-Forwarded-For` from right to left, because the rightmost entries were written by your own proxies. It skips trusted proxies and uses the first address that isn't one. It stops at an entry it can't parse.

So if a client sends `X-Forwarded-For: 6.6.6.6` and connects from `198.51.100.9`, the app receives `6.6.6.6, 198.51.100.9` from Caddy, reads `198.51.100.9` first, and never reaches the fake entry. Caddy itself also replaces an `X-Forwarded-For` sent by an untrusted client by default. The result is logged as `client_ip`.

`docker-compose.yml` fixes the network's subnet to `172.30.0.0/24` and sets `TRUSTED_PROXIES` to the same range, so the two always match. Without the fixed subnet, Docker picks a different range per machine. The whole subnet is trusted because both Caddy and `web` add entries to the list. If the range clashes with a network on the server, change both values together.

On macOS with colima, `client_ip` shows `172.30.0.1`, the network gateway, because colima's port forwarding hides the real address. On a Linux server with published ports, Caddy sees the real client.

Rate limits per IP use the same address, so every user on colima shares one counter: 10 registrations an hour in total, for example. Set `RATE_LIMIT_ENABLED=false` in `.env` if that gets in the way locally. The Compose network is IPv4 only, so IPv6 visitors may also show up as the gateway on a Linux server; before going live, check `client_ip` in the logs with requests from both.
