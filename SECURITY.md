# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.5.x   | Yes       |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, discussions, or pull requests.

Instead, report vulnerabilities privately via one of the following channels:

1. **GitHub Private Vulnerability Reporting** — use the **Security** tab of this repository and click **Report a vulnerability**.
2. If private vulnerability reporting is unavailable, open a minimal placeholder issue asking for a private contact channel without disclosing any technical details, exploit steps, or affected credentials.

When submitting a report, please include:
- A concise description of the vulnerability and its potential impact.
- Steps to reproduce (or a proof of concept).
- Affected version(s) and relevant configuration details (e.g., realm settings, OAuth2/OIDC flow, MFA configuration).

## Response Process

- We aim to acknowledge receipt of a report within **72 hours**.
- Once confirmed, we will work on a fix and coordinate disclosure before publishing a patched release.
- Please allow reasonable time to investigate and remediate before public disclosure.

## Security Defaults & Deployment Checklist

- Always generate a unique 32-byte Base64 `WARDEN_SECURITY_MASTER_KEY` (`openssl rand -base64 32`) — or mount it via `WARDEN_SECURITY_MASTER_KEY_FILE` — and keep it out of version control.
- Configure `WARDEN_PUBLIC_URL` to your canonical public HTTPS URL (e.g. `https://auth.example.com`) so password reset and email verification links never rely on request headers.
- Run Warden behind TLS in production (reverse proxy or ingress terminating HTTPS). Enable `SERVER_FORWARD_HEADERS_STRATEGY=framework` **only** when your reverse proxy strictly overwrites client `X-Forwarded-For`, `X-Forwarded-Host`, and `X-Forwarded-Proto` headers.
- Keep `/actuator/prometheus` disabled (`WARDEN_METRICS_PROMETHEUS_ACCESS=none`) or blocked from public access at your reverse proxy.
- Use strong, unique PostgreSQL credentials (`WARDEN_DB_PASSWORD`).
- Do not enable the `dev` Spring profile in production (`DevDataSeeder` seeds default local credentials only under `dev`).
- Keep `WARDEN_HEALTH_SHOW_DETAILS=never` in public-facing deployments.
