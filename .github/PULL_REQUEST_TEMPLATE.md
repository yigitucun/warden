## Summary

<!-- Briefly describe what this pull request changes and why. -->

## Related Issue

<!-- e.g., Fixes #123 -->

## Checklist

- [ ] Tests added/updated and passing (`./gradlew test --console=plain`)
- [ ] Spring AOT compilation checked (`./gradlew processAot compileAotJava -Pnative=true --console=plain`), if dependencies, reflection, serialization, or AOT-sensitive code changed
- [ ] Existing Flyway migrations remain unchanged (only new `V{next}__*.sql` migrations added, if needed)
- [ ] Multi-realm `realm_id` isolation preserved (including cross-realm tests where applicable)
- [ ] EN/TR i18n parity verified (`I18nMessageKeysTest`), if UI strings changed
- [ ] Strict CSP compliance verified (no inline `<script>`, `on*=`, or inline styles), if JTE templates or JS changed
