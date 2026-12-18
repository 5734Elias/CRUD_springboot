# Changelog

## [Unreleased — PR B (`feat/user-management-security`)]
- Refatoração para arquitetura modular (`config`, `security`, `auth`, `user`, `exception`, `common`).
- Padronização de erros com `ProblemDetail` (RFC 9457).
- Novos endpoints: `PUT /users/me`, `PATCH /users/me/password`, `GET /users` paginado/filtrado, `PATCH /users/{id}/status`, `PATCH /users/{id}/role`.
- Invalidação imediata de JWT via `tokenVersion`, proteção transacional do último administrador ativo e bootstrap administrativo controlado por env.

## [PR A] — 2026-12-18 (`83c8215`)
- Atualização para Java 21 LTS, Spring Boot 4.2.1, SpringDoc 3.3.0, Maven Wrapper 3.3.4, JaCoCo 0.8.16, Dockerfile Java 21 e Trivy 0.35.0 (0.69.3) com gate bloqueante `CRITICAL,HIGH`.
