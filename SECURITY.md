# Política de Segurança — `CRUD_springboot`

## Controles Implementados
- **Segredo JWT externo obrigatório:** `app.jwt.secret=${APP_JWT_SECRET}` sem fallback fixo; `JwtService` valida mínimo de 32 bytes e rejeita placeholders na inicialização.
- **Console H2 desabilitado por padrão:** `spring.h2.console.enabled=false` e rota `/h2-console/**` removida das permissões públicas em `SecurityConfig`.
- **Actuator restrito:** apenas `/actuator/health` exposto publicamente com `show-details=never`.
- **Senhas:** hash com `BCryptPasswordEncoder`, nunca retornadas em respostas REST.
- **Containerização:** `Dockerfile` multi-stage em `eclipse-temurin:21-jre-alpine` executando com usuário não-root (`appuser`), sem segredos embutidos na imagem.

## Riscos Residuais e Evoluções Planejadas
- **Histórico Git anterior ao PR #1:** um segredo educacional de laboratório permanece no histórico anterior à correção (sem evidência de uso em produção).
- **PR B (próxima etapa):** `ProblemDetail` (RFC 9457), bootstrap administrativo controlado, proteção do último administrador ativo, revalidação/invalidação de JWT após perda de privilégio ou alteração de senha.
- **PR C (futura etapa):** persistência em PostgreSQL + Flyway + Docker Compose.
