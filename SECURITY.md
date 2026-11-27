# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `aiospectrum`, please open a private security advisory on GitHub rather than a public issue.

## Security Design

- Authentication uses Spectrum OAuth2/PKCE browser login only; direct password authentication is intentionally not implemented.
- Account unique identifiers are derived as SHA-256 digests so raw account numbers are never stored or exposed as identifiers.
- Account billing queries request only non-PII billing summary fields and omit street addresses, phone numbers, email addresses, and customer names.
- Destructive factory reset mutations are intentionally excluded.
