# ADR 0001 — Java 21 LTS, Spring Boot 4.2.1 e Invalidação de JWT por `tokenVersion`

- **Status:** Aceito (PR A + PR B)
- **Contexto:** Linhas Spring Boot 3.4/3.5 atingiram fim de suporte OSS; tokens stateless precisam ser invalidados imediatamente após troca de senha, desativação ou alteração de privilégio.
- **Decisão:** Adotar Java 21 LTS + Spring Boot 4.2.1 + SpringDoc 3.3.0, e armazenar `tokenVersion` em `tb_users`, validado por requisição em `JwtAuthenticationFilter`.
- **Consequências:** Uma consulta leve por requisição autenticada garante revogação imediata sem depender de blocklist externa em memória.
