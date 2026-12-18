# auth-crud-springboot

Módulo Maven da API REST de autenticação e gerenciamento de usuários (**Java 21 LTS**, **Spring Boot 4.2.1**, **SpringDoc 3.3.0**, **JaCoCo 0.8.16**).

## Testes e Cobertura (Maven Wrapper)
```bash
# Linux / macOS
./mvnw test
./mvnw verify

# Windows PowerShell
.\mvnw.cmd test
.\mvnw.cmd verify
```
O relatório JaCoCo é gerado em `target/site/jacoco/index.html`.

## Execução Local
Defina `APP_JWT_SECRET` com pelo menos 32 bytes (consulte o `README.md` na raiz) e execute:
```bash
./mvnw spring-boot:run
```
- Saúde da aplicação: `GET http://localhost:8080/actuator/health`
- Swagger UI: `http://localhost:8080/swagger-ui.html`
- Console H2: **desabilitado por padrão** (`spring.h2.console.enabled=false`).
