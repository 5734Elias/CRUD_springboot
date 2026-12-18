# Modelo de Ameaças — NEXLYA User Management API

| Ameaça | Mitigação Implementada |
| :--- | :--- |
| Escalada de privilégios / Mass Assignment | `RegisterRequest` e `UpdateProfileRequest` não aceitam `role` nem `active`; alteração de papel exige `ADMIN` |
| IDOR / BOLA | Operações `/users/me*` usam exclusivamente o principal autenticado; `/users/{id}*` exigem `ADMIN` |
| Reuso de JWT após troca de senha ou desativação | `tokenVersion` validado contra o banco em `JwtAuthenticationFilter` |
| Exclusão/desativação do último admin | Bloqueio transacional com `LockModeType.PESSIMISTIC_WRITE` (`409 Conflict`) |
| Exposição de stack trace | `GlobalExceptionHandler` com `ProblemDetail` RFC 9457 sem detalhes internos |
| Segredos hardcoded | `APP_JWT_SECRET` e bootstrap admin externos e validados na inicialização |
