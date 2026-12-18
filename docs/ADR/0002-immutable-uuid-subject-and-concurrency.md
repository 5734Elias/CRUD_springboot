# ADR 0002 — Identidade Imutável por UUID (`publicId`) no JWT, Concorrência e Bootstrap

- **Status:** Aceito (PR B v2.6.1)
- **Contexto:**
  1. Usar `email` ou `id` numérico sequencial como `subject` do JWT gera risco de colisão em reutilização de e-mails após exclusão de conta ou reinicialização do banco H2/restauração.
  2. Tokens legados com `sub` de e-mail não devem ser aceitos silenciosamente após a migração do formato.
  3. Operações concorrentes podem sobrescrever atualizações ou remover o último `ADMIN` ativo.
- **Decisão:**
  1. Adicionar `publicId` (`UUID`) imutável em `tb_users` e utilizá-lo como `subject` (`sub`) do JWT, mantendo `id` numérico interno e validando `uid`, `iss`, `aud`, `exp` e `ver` (`tokenVersion`).
  2. Rejeitar tokens legados sem UUID no `sub`; usuários devem autenticar-se novamente após a atualização.
  3. Adicionar `@Version rowVersion` independente de `tokenVersion` e lock pessimista determinístico (`order by id asc`) nas operações de proteção ao último `ADMIN` ativo.
  4. Serializar bootstrap administrativo via `TransactionTemplate` (`REQUIRES_NEW`) + rollback limpo + revalidação em transação independente.
- **Limitações H2 & Obrigação PR C:** testes de concorrência executados em H2 em memória devem ser revalidados contra PostgreSQL real via Testcontainers no **PR C**.
