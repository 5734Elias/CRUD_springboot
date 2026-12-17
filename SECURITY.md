# Política de Segurança — CRUD Spring Boot

## Gestão de Segredos JWT
- A aplicação exige a variável de ambiente `APP_JWT_SECRET` (mínimo de 32 bytes para HS256).
- Não existe segredo fixo de fallback no código ou em `application.properties`.
- A inicialização falha imediatamente (`IllegalStateException`) caso o segredo esteja ausente, curto ou contenha placeholders inseguros.

## Recomendações de Operação
- Nunca versionar arquivos `.env` ou segredos reais.
- Para uso além de laboratório local, desabilitar o console H2 (`spring.h2.console.enabled=false`), utilizar banco relacional persistente com TLS e rotacionar periodicamente `APP_JWT_SECRET`.
