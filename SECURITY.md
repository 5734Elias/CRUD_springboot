# Política de Segurança — `CRUD_springboot`

## Controles Implementados
- **Identidade imutável no JWT (`publicId` UUID):** `sub` usa `UUID` imutável (não reutilizável após exclusão de conta ou reinício de sequência), com validação estrita de `iss`, `aud`, `exp`, `alg=HS256`, `uid` e `ver` (`tokenVersion`).
- **Invalidação imediata de sessões (`tokenVersion`):** alterada automaticamente em troca de senha, troca de e-mail, alteração de papel e desativação de conta.
- **Comportamento fail-closed:** `JwtAuthenticationFilter` diferencia tokens inválidos (`401`) de falhas operacionais no banco (`503`), nunca registrando tokens, senhas ou hashes em logs.
- **Concorrência transacional:** `@Version rowVersion` independente de `tokenVersion` (conflitos retornam `409 Conflict` via `ProblemDetail`) e locks determinísticos para proteger o último `ADMIN` ativo.
- **BCrypt & Validação:** senhas validadas contra o limite de 72 bytes UTF-8 do BCrypt; prevenção de *mass assignment* e escalada de privilégios.
- **Bootstrap administrativo:** desabilitado por padrão, sem credenciais fixas, serializado na mesma JVM (`BOOTSTRAP_LOCK`) com `TransactionTemplate` (`REQUIRES_NEW`); nunca promove `USER` existente nem redefine senha silenciosamente. *Nota: não é coordenado entre múltiplas instâncias até o PR C (PostgreSQL).*
- **Revalidação transacional de ator administrativo:** operações sensíveis (`update`, `updateStatus`, `updateRole`, `delete`) revalidam identidade, papel `ADMIN`, estado ativo e `tokenVersion` do ator dentro da transação sob lock determinístico.
- **Console H2 e Actuator:** H2 desabilitado por padrão; Actuator expõe apenas `/actuator/health` (`show-details=never`).

## Limitações Conhecidas e Próximas Etapas (PR C)
- **Rate limiting:** controle contra abuso/força bruta planejado para etapas futuras (não implementado nesta versão).
- **H2 em memória e bootstrap multi-instância:** os testes de concorrência atuais validam o comportamento em uma única JVM com H2; no **PR C** serão obrigatórios: coordenação transacional no PostgreSQL, criação inicial sem registros `ADMIN`, testes com instâncias independentes e e-mails distintos, além de revalidação completa com Testcontainers.
- **Histórico Git anterior ao PR #1:** um segredo educacional de laboratório permanece no histórico anterior à correção (sem evidência de uso em produção).
