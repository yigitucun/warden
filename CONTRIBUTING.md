# Contributing to Warden

Thank you for your interest in contributing to **Warden**! Every bug report, documentation improvement, test, and pull request helps keep Warden lightweight, secure, and reliable.

## Prerequisites

- **Java 25** (Eclipse Temurin or compatible JDK)
- **Node.js 24+** (for Tailwind CSS / Basecoat CSS asset compilation only)
- **Docker** (for local PostgreSQL and Testcontainers integration tests)

## Local Build & Test

1. Build frontend CSS assets (Tailwind CSS 4 + Basecoat CSS 1.5.2):

   ```bash
   npm ci && npm run build
   ```

2. Run the full test suite (unit, Modulith, ArchUnit, i18n, and Testcontainers integration tests):

   ```bash
   ./gradlew test --console=plain
   ```

   On **Windows (PowerShell)**, use the wrapper with `--no-daemon`:

   ```powershell
   .\gradlew.bat test --no-daemon --console=plain
   ```

3. Verify Spring AOT compilation (required when changing dependencies, reflection, serialization, or AOT-sensitive configuration):

   ```bash
   ./gradlew processAot compileAotJava -Pnative=true --console=plain
   ```

   On **Windows (PowerShell)**:

   ```powershell
   .\gradlew.bat processAot compileAotJava -Pnative=true --no-daemon --console=plain
   ```

> **Tip:** Never manually edit the generated `src/main/resources/static/css/main.css`. Edit `src/main/tailwind/input.css` and run `npm run build`.

## Architecture & Quality Rules

Warden enforces strict architectural, security, and UI invariants in CI:

- **Spring Modulith 2.1.3 strict module boundaries:** Verified by `WardenModulithTest`. Modules must communicate only through explicitly exposed public application services, not internal packages.
- **6 ArchUnit rules:** Verified by `WardenArchitectureTest` (no Spring context required):
  1. `webLayerMustNotDependOnPersistence` — Controllers and filters must go through application services, never repositories, `JdbcClient`, or `JdbcTemplate` directly.
  2. `domainLayerMustNotDependOnWebOrInfrastructure` — Domain models stay decoupled from web, filter, and infrastructure packages.
  3. `tenantScopedCrudRepositoriesMustNotUseUnscopedMethods` — Tenant-scoped `CrudRepository` instances must not be accessed via unscoped `findById`, `deleteById`, `findAll`, or `existsById`.
  4. `realmModuleMustNotDependOnFeatureModules` — Core `realm` stays free of feature-module dependencies.
  5. `apiModuleMustNotBeDependedOnByOtherFeatureModules` — The REST API layer is a top-level delivery layer.
  6. `topLevelModulesShouldBeFreeOfCycles` — Top-level feature modules must form a strict DAG with zero cycles.
- **Immutable Flyway migrations:** Never edit an existing migration file. Always add a new migration using `V{next}__description.sql`.
- **Strict multi-realm isolation:** Every realm-owned entity must include `realm_id`, enforce realm scoping at both persistence and application layers, and include explicit cross-realm tests for new behavior.
- **Strict CSP compliance:** Pages enforce `script-src 'self'` with zero inline `<script>` tags, zero inline `on*=` event handler attributes, and zero inline styles. Place client-side behavior in external JS files under `src/main/resources/static/js/`.
- **Basecoat `1.5.2` (`nova`) UI conventions:** Use native Basecoat components and attribute conventions (`data-variant`, `data-size`, `<dialog class="dialog">`, semantic tokens) instead of legacy modifier classes, custom wrappers, or external CDN assets.
- **100% EN/TR i18n parity:** Verified by `I18nMessageKeysTest`. Every user-facing message key added or updated in English must have a matching Turkish translation (and vice versa).

## Commit Style

Please follow [Conventional Commits](https://www.conventionalcommits.org/) for commit messages and PR titles:

- `feat:` — New feature
- `fix:` — Bug fix
- `docs:` — Documentation changes
- `refactor:` — Code refactoring without behavioral changes
- `test:` — Adding or updating tests
- `chore:` — Build, CI, dependency, or maintenance tasks

Keep pull requests focused on a single logical change whenever possible, and avoid introducing new dependencies or GraalVM-incompatible libraries without prior discussion.

## Pull Request Process

1. Fork the repository and create a branch from `main`.
2. Make your change following the architecture and security rules above.
3. Add or update unit, integration, and cross-realm tests as appropriate.
4. Ensure `npm ci && npm run build` and `./gradlew test --console=plain` pass (and run the Spring AOT check if applicable).
5. Open a pull request and complete the checklist in the PR template.

## Security Reporting

**Do not** open public GitHub issues, discussions, or pull requests for security vulnerabilities.

Please report vulnerabilities privately following [SECURITY.md](SECURITY.md).
