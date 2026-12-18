# Arquitetura Modular — NEXLYA User Management API

## Estrutura de Pacotes (`com.example.authcrud`)
- `config/`: `OpenApiConfig`, `AdminBootstrapRunner` (bootstrap controlado por env).
- `security/`: `SecurityConfig` (stateless + ProblemDetail 401/403), `JwtService` (HS256 + `tokenVersion`), `JwtAuthenticationFilter` (revalidação no banco por requisição).
- `auth/`: `AuthController`, `AuthService`, `RegisterRequest`, `LoginRequest`, `AuthResponse`.
- `user/`: `UserController`, `UserService`, `UserRepository`, `User`, `Role`, DTOs de entrada/saída.
- `exception/`: `GlobalExceptionHandler` (RFC 9457 `ProblemDetail`) e exceções de domínio.
- `common/`: `EmailNormalizer`, `PageResponse`.

## Ciclo de Vida do Token JWT
1. No login/registro, o token é emitido com `sub` (e-mail normalizado), `uid`, `role` e `ver` (`tokenVersion`).
2. Em cada requisição autenticada, `JwtAuthenticationFilter` consulta o usuário no banco e rejeita o token caso a conta esteja inativa ou `ver != user.getTokenVersion()`.
3. Alteração de senha, desativação de conta ou mudança de papel incrementam `tokenVersion`, invalidando tokens antigos imediatamente.
