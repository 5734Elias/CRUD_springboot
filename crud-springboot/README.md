# Auth CRUD (Spring Boot) - Login/Registro com JWT

Projeto de portfólio com autenticação completa (registro e login) usando **Spring Boot 3**, **Spring Security** e **JWT**.
Inclui também **CRUD de usuários**, **Bean Validation**, **Swagger** e **Docker**.

## Stack
- Java 17
- Spring Boot 3 (Web)
- Spring Security (stateless)
- JWT (JJWT)
- Spring Data JPA + Hibernate
- Bean Validation
- OpenAPI / Swagger UI
- H2 Database (DEV)
- Docker

## Rodar localmente
```bash
mvn clean package
mvn spring-boot:run
```
Swagger: http://localhost:8080/swagger-ui.html  
H2 Console: http://localhost:8080/h2-console  

## Fluxo (como testar)
1) Registrar:
```bash
curl -X POST http://localhost:8080/auth/register   -H "Content-Type: application/json"   -d '{"name":"Elias","email":"elias@email.com","password":"123456"}'
```

2) Login (pega token):
```bash
curl -X POST http://localhost:8080/auth/login   -H "Content-Type: application/json"   -d '{"email":"elias@email.com","password":"123456"}'
```

3) Usar token:
```bash
curl http://localhost:8080/users/me   -H "Authorization: Bearer SEU_TOKEN_AQUI"
```

## Autorização (ADMIN)
- `/users/me` → qualquer usuário autenticado
- CRUD de `/users` → apenas `ADMIN` (para demonstrar autorização)

Para demo, todo usuário nasce como USER. Você pode mudar para ADMIN no H2 Console (DEV):
- tabela `TB_USERS`, coluna `ROLE` -> `ADMIN`

## Docker
```bash
mvn clean package
docker build -t auth-crud .
docker run --rm -p 8080:8080 auth-crud
```

---
Autor: Elias Ribeiro dos Reis
