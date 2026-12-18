<p align="right">
  <a href="README.md">Português</a> | <strong>English</strong>
</p>

# NEXLYA User Management API (`CRUD_springboot`)

REST API for authentication and user management built with **Java 21 LTS**, **Spring Boot 4.2.1**, **Spring Security**, **Spring Data JPA**, **JWT (`jjwt` 0.12.6)**, **ProblemDetail (RFC 9457)**, and **SpringDoc OpenAPI 3.3.0**.

## Implemented Features (PR B)
- **Authentication:** `POST /auth/register`, `POST /auth/login` (normalized emails, BCrypt password hashing, disabled account rejection).
- **Self-Service (`/users/me`):** profile retrieval (`GET`), safe name update (`PUT`), and password change requiring current password (`PATCH /users/me/password`) with immediate invalidation of prior tokens (`tokenVersion`).
- **Administration (`ADMIN`):** paginated/filtered/sorted listing (`GET /users`), user lookup (`GET /users/{id}`), status toggle (`PATCH /users/{id}/status`), controlled role change (`PATCH /users/{id}/role`), and deletion (`DELETE /users/{id}`), with transactional protection of the last active administrator.
- **Controlled Admin Bootstrap:** gated by `APP_BOOTSTRAP_ADMIN_ENABLED` (disabled by default, idempotent, no hardcoded credentials).

## Technical Documentation
- [Architecture](docs/ARCHITECTURE.md) · [API & Authorization Matrix](docs/API.md) · [Threat Model](docs/THREAT-MODEL.md) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md)

## Local Execution
```bash
export APP_JWT_SECRET="$(openssl rand -base64 48)"
cd crud-springboot
./mvnw verify
./mvnw spring-boot:run
```
