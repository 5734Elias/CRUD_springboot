# Contratos da API, Matriz de Autorização e Compatibilidade

## Matriz de Autorização
| Endpoint | Anônimo | `USER` | `ADMIN` | Códigos |
| :--- | :---: | :---: | :---: | :--- |
| `POST /auth/register` | Sim | Sim | Sim | `201`, `400`, `409` |
| `POST /auth/login` | Sim | Sim | Sim | `200`, `400`, `401`, `403` |
| `GET /actuator/health` | Sim | Sim | Sim | `200` |
| `GET /users/me`, `PUT /users/me` | `401` | Próprio (`publicId`) | Próprio (`publicId`) | `200`, `400`, `401`, `409` |
| `PATCH /users/me/password` | `401` | Próprio (`publicId`) | Próprio (`publicId`) | `204`, `400`, `401`, `409` |
| `GET /users` (paginado/filtrado) | `401` | `403` | Sim | `200`, `400`, `401`, `403` |
| `GET /users/{id}`, `PUT /users/{id}` | `401` | `403` | Sim | `200`, `400`, `401`, `403`, `404`, `409` |
| `PATCH /users/{id}/status`, `PATCH /users/{id}/role` | `401` | `403` | Sim | `200`, `400`, `401`, `403`, `404`, `409` |
| `DELETE /users/{id}` | `401` | `403` | Sim | `204`, `401`, `403`, `404`, `409` |

## Mudanças Incompatíveis em Relação à `main` (PR B)
1. **`GET /users`:** passou de `List<UserResponse>` para `PageResponse<UserResponse>` (`content`, `page`, `size`, `totalElements`, `totalPages`, `last`) com limite `size <= 100`. *Migração:* clientes devem ler `response.content`.
2. **`DELETE /users/{id}`:** passou de `200 OK` para `204 No Content` (padrão REST sem corpo). *Migração:* aceitar `200` e `204` ou verificar `204`.
3. **Remoção de `PATCH /users/{id}/password`:** substituído por `PATCH /users/me/password` exigindo `currentPassword` (fluxo seguro de autoatendimento).
4. **Formato JWT (`sub` UUID + `iss` + `aud`):** tokens legados baseados em e-mail no `sub` são rejeitados; requer nova autenticação após atualização.
