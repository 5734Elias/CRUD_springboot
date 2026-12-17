# CRUD Spring Boot — API REST com Spring Security e JWT

API REST educacional desenvolvida em **Java 17** e **Spring Boot 3.2.5**, demonstrando arquitetura em camadas, autenticação stateless com **JWT**, autorização baseada em papéis (`@PreAuthorize`), validação de entrada, documentação **OpenAPI/Swagger** e empacotamento com **Docker**.

## Pré-requisitos
- Java 17+ e Maven 3.9+ (ou Docker)

## Configuração Obrigatória (Segurança)
A aplicação **não possui segredo JWT fixo**. Defina uma chave aleatória forte com pelo menos 32 bytes antes de executar:

```bash
cp .env.example .env
# Linux/macOS:
export APP_JWT_SECRET="$(openssl rand -base64 48)"
# PowerShell:
$env:APP_JWT_SECRET="defina-uma-chave-aleatoria-forte-com-pelo-menos-32-bytes"
```

## Execução e Testes
```bash
# Executar testes automatizados (unitários + integração de segurança)
mvn -f crud-springboot/pom.xml test

# Executar aplicação localmente
mvn -f crud-springboot/pom.xml spring-boot:run
```

Documentação interativa local: `http://localhost:8080/swagger-ui.html`.  
Consulte [SECURITY.md](SECURITY.md) e [crud-springboot/README.md](crud-springboot/README.md) para mais detalhes.
