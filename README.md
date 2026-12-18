# NEXLYA User Management API (`CRUD_springboot`)

API REST de autenticação e gerenciamento de usuários construída com **Java 21 LTS**, **Spring Boot 4.2.1**, **Spring Security**, **Spring Data JPA**, **JWT (`jjwt` 0.12.6)** e **SpringDoc OpenAPI 3.3.0**.

## Stack e Ferramentas (PR A)
- **Java:** `21 LTS` (Eclipse Temurin)
- **Spring Boot:** `4.2.1` + Spring Boot Actuator (`/actuator/health`)
- **OpenAPI:** `springdoc-openapi` `3.3.0`
- **Cobertura:** JaCoCo `0.8.16`
- **Build:** Maven Wrapper `3.3.2` (`Apache Maven 3.9.9`)
- **Banco atual:** H2 em memória (console H2 desabilitado por padrão). *PostgreSQL + Flyway planejados para o PR C.*

## Pré-requisitos
- **Java 21 LTS** (ou Docker)
- Não é necessário instalar Maven globalmente (utilize `./mvnw` no Linux/macOS ou `.\mvnw.cmd` no Windows)

## Geração Segura de `APP_JWT_SECRET` (mínimo 32 bytes)
**Linux / macOS:**
```bash
export APP_JWT_SECRET="$(openssl rand -base64 48)"
```

**Windows (PowerShell):**
```powershell
$bytes = New-Object byte[] 48
[System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
$env:APP_JWT_SECRET = [Convert]::ToBase64String($bytes)
```

## Execução Local com Maven Wrapper
**Linux / macOS:**
```bash
cd crud-springboot
./mvnw verify
./mvnw spring-boot:run
```

**Windows (PowerShell):**
```powershell
cd crud-springboot
.\mvnw.cmd verify
.\mvnw.cmd spring-boot:run
```

## Execução com Docker (Java 21 Multi-stage)
```bash
docker build -t crud-springboot:local crud-springboot
docker run --rm -p 8080:8080 -e APP_JWT_SECRET="$APP_JWT_SECRET" crud-springboot:local
```

## Verificação do Actuator
```bash
curl http://localhost:8080/actuator/health
# Esperado: {"status":"UP"}
```
> **Nota:** o bootstrap administrativo controlado será implementado no PR B; não utilize promoção manual via console H2.

## Segurança
Consulte [SECURITY.md](SECURITY.md).
