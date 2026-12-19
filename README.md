# Warden

Lightweight, self-hosted Identity and Access Management (IAM) server supporting multi-realm OAuth2 and OpenID Connect, shipped as a single GraalVM Native Image with PostgreSQL as its only external dependency.

## Features

- **Multi-realm OAuth2 & OpenID Connect** — isolated realms, Authorization Code + PKCE, Client Credentials, Discovery, JWKS rotation, UserInfo, Token Revocation, Introspection, and refresh token rotation powered by Spring Authorization Server.
- **RBAC** — realm-scoped users, roles, and JWT role claims.
- **TOTP MFA & Recovery Codes** — RFC 6238 authenticator setup with local inline SVG QR codes, replay protection, single-use hashed recovery codes, and optional realm-wide MFA enforcement.
- **Google & GitHub Social Login** — realm-scoped external Identity Providers with encrypted client secrets, CSRF `state`/OIDC `nonce` protection, and automatic user provisioning.
- **Self-Service Flows** — realm-configurable self-registration, email verification, and anti-enumeration password reset backed by per-realm SMTP configuration.
- **User Account Portal** — profile management, password changes, MFA management, and self-service active session revocation.
- **Active Sessions & Force Logout** — track active HTTP sessions per user and revoke individual sessions or all sessions (including OAuth2 authorizations).
- **Security Hardening** — Argon2 password hashing, AES-256-GCM encryption for sensitive secrets and signing keys, realm password policies, brute-force login lockout, strict CSP/security headers, and security audit logging.
- **Fast, Low-Memory Runtime** — Java 25, Spring Boot 4, Spring Data JDBC, Spring Session JDBC, server-side rendered JTE + htmx + Tailwind CSS 4 + Basecoat CSS, compiled to a GraalVM Native Image.

## Quickstart (Docker Compose)

1. Copy the environment template and set a strong database password and master key:

```bash
cp .env.example .env
# Generate WARDEN_SECURITY_MASTER_KEY:
openssl rand -base64 32
```

2. Build the native container image (or point `WARDEN_IMAGE` to a published image):

```bash
./gradlew bootBuildImage --imageName=warden:0.1.0
```

3. Start PostgreSQL and Warden:

```bash
docker compose -f compose.yml up -d
```

Warden listens on `http://localhost:8080` by default. Health and readiness probes are exposed at `/actuator/health`.

## Local Development

Prerequisites: Java 25, Node.js (for Tailwind CSS / Basecoat build), and Docker (for PostgreSQL and Testcontainers).

```bash
# Install CSS tooling and build minified stylesheet
npm ci
npm run build

# Run full test suite (includes Testcontainers PostgreSQL + AOT checks)
./gradlew test --console=plain

# Build a GraalVM Native Image container via Cloud Native Buildpacks
./gradlew bootBuildImage
```

For local runs with hot-reloaded JTE templates and seeded dev data (`admin` / `admin123` in realm `master`), copy `.env.local.example` to `.env.local`, start Postgres with `docker compose up -d`, and run:

```bash
./gradlew bootRun --args='--spring.profiles.active=dev'
```

## Security

Please review [SECURITY.md](SECURITY.md) for private vulnerability reporting and production hardening guidance.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Yiğit Ali Uçun.
