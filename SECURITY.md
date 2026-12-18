# Política de Segurança — `CRUD_springboot`

## Controles Implementados
- **Identidade imutável no JWT (`publicId` UUID):** `sub` usa `UUID` imutável (não reutilizável após exclusão de conta ou reinício de sequência), com validação estrita de `iss`, `aud`, `exp`, `alg=HS256`, `uid` e `ver` (`tokenVersion`).
- **Invalidação imediata de sessões (`tokenVersion`):** alterada automaticamente em troca de senha, troca de e-mail, alteração de papel e desativação de conta.
- **Comportamento fail-closed:** `JwtAuthenticationFilter` diferencia tokens inválidos (`401`) de falhas operacionais no banco (`503`), nunca registrando tokens, senhas ou hashes em logs.
- **Concorrência transacional:** `@Version rowVersion` independente de `tokenVersion` (conflitos retornam `409 Conflict` via `ProblemDetail`) e locks determinísticos para proteger o último `ADMIN` ativo.
- **BCrypt & Validação:** senhas validadas contra o limite de 72 bytes UTF-8 do BCrypt; prevenção de *mass assignment* e escalada de privilégios.
- **Bootstrap administrativo:** desabilitado por padrão, sem credenciais fixas, serializado e idempotente; nunca promove `USER` existente nem redefine senha silenciosamente.
- **Console H2 e Actuator:** H2 desabilitado por padrão; Actuator expõe apenas `/actuator/health` (`show-details=never`).

## Limitações Conhecidas e Próximas Etapas
- **Rate limiting:** controle contra abuso/força bruta planejado para etapas futuras (não implementado nesta versão).
- **H2 em memória:** os testes de concorrência atuais validam o comportamento no H2 e serão obrigatoriamente revalidados no **PostgreSQL com Testcontainers** no **PR C**.
- **Histórico Git anterior ao PR #1:** um segredo educacional de laboratório permanece no histórico anterior à correção (sem evidência de uso em produção).
