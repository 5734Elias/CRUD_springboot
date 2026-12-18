# Changelog

## [Unreleased — PR B (`feat/user-management-security`)]
- Identidade imutável `publicId` (`UUID`) no `subject` do JWT com validação de `iss`, `aud`, `exp`, `uid` e `ver`, além de comportamento *fail-closed* (`503`) em falhas de banco no filtro.
- Controle otimista `@Version rowVersion` independente de `tokenVersion`, locks determinísticos para proteção do último `ADMIN` ativo e tratamento de conflitos `409` via `ProblemDetail` (RFC 9457).
- Bootstrap administrativo serializado (`TransactionTemplate` `REQUIRES_NEW`) sem promoção indevida de `USER` e validação do limite de 72 bytes UTF-8 do BCrypt.
- Novos endpoints (`/users/me` `PUT`, `/users/me/password` `PATCH`, `GET /users` paginado/filtrado, `PATCH /users/{id}/status`, `PATCH /users/{id}/role`) e testes unitários, de segurança, bootstrap e concorrência multi-thread.

## [PR A] — 2026-12-18 (`83c8215`)
- Atualização para Java 21 LTS, Spring Boot 4.2.1, SpringDoc 3.3.0, Maven Wrapper 3.3.4, JaCoCo 0.8.16, Dockerfile Java 21 e Trivy Action 0.35.0 (scanner 0.69.3) com gate bloqueante `CRITICAL,HIGH`.
