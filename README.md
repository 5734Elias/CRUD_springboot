<p align="right">
  <strong>Português</strong> | <a href="README.en.md">English</a>
</p>

# NEXLYA User Management API (`CRUD_springboot`)

API REST de autenticação e gerenciamento de usuários com **Java 21 LTS**, **Spring Boot 4.2.1**, **Spring Security**, **Spring Data JPA**, **JWT (`jjwt` 0.12.6)**, **ProblemDetail (RFC 9457)** e **SpringDoc OpenAPI 3.3.0**.

## Funcionalidades Implementadas (PR B)
- **Autenticação:** `POST /auth/register`, `POST /auth/login` (e-mails normalizados, hash BCrypt, bloqueio de contas desativadas).
- **Autoatendimento (`/users/me`):** consulta (`GET`), atualização segura do próprio nome (`PUT`) e troca de senha exigindo senha atual (`PATCH /users/me/password`) com invalidação imediata de tokens anteriores (`tokenVersion`).
- **Administração (`ADMIN`):** listagem paginada/filtrada/ordenada (`GET /users`), consulta (`GET /users/{id}`), ativação/desativação (`PATCH /users/{id}/status`), alteração controlada de papel (`PATCH /users/{id}/role`) e exclusão (`DELETE /users/{id}`), com proteção transacional contra remoção/desativação/rebaixamento do último administrador ativo.
- **Bootstrap administrativo:** controlado via `APP_BOOTSTRAP_ADMIN_ENABLED` (desabilitado por padrão, idempotente, sem credenciais fixas).

## Documentação Técnica
- [Arquitetura e Pacotes](docs/ARCHITECTURE.md)
- [Contratos da API e Matriz de Autorização](docs/API.md)
- [Modelo de Ameaças](docs/THREAT-MODEL.md)
- [Política de Segurança](SECURITY.md)
- [ADR 0001 — Java 21, Spring Boot 4 e tokenVersion](docs/ADR/0001-java21-spring-boot-4-jwt-token-version.md)
- [Changelog](CHANGELOG.md)

## Execução Local (Maven Wrapper)
Defina `APP_JWT_SECRET` (mínimo 32 bytes):
```bash
export APP_JWT_SECRET="$(openssl rand -base64 48)"
cd crud-springboot
./mvnw verify
./mvnw spring-boot:run
```
*(No Windows PowerShell: `.\mvnw.cmd verify` e `.\mvnw.cmd spring-boot:run`.)*
