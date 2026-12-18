# Contratos da API e Matriz de Autorização

## Matriz de Autorização
| Endpoint | Anônimo | `USER` | `ADMIN` | Códigos |
| :--- | :---: | :---: | :---: | :--- |
| `POST /auth/register` | Sim | Sim | Sim | `201`, `400`, `409` |
| `POST /auth/login` | Sim | Sim | Sim | `200`, `400`, `401`, `403` |
| `GET /actuator/health` | Sim | Sim | Sim | `200` |
| `GET /users/me`, `PUT /users/me` | `401` | Próprio | Próprio | `200`, `400`, `401` |
| `PATCH /users/me/password` | `401` | Próprio | Próprio | `204`, `400`, `401` |
| `GET /users` (paginado/filtrado) | `401` | `403` | Sim | `200`, `400`, `401`, `403` |
| `GET /users/{id}`, `PUT /users/{id}` | `401` | `403` | Sim | `200`, `400`, `401`, `403`, `404`, `409` |
| `PATCH /users/{id}/status`, `PATCH /users/{id}/role` | `401` | `403` | Sim | `200`, `400`, `401`, `403`, `404`, `409` |
| `DELETE /users/{id}` | `401` | `403` | Sim | `204`, `401`, `403`, `404`, `409` |

## Parâmetros de Paginação e Filtros (`GET /users`)
- `page` (`>= 0`, padrão `0`), `size` (`1..100`, padrão `20`)
- `sortBy` (allowlist: `id`, `name`, `email`, `createdAt`, `updatedAt`), `direction` (`asc`/`desc`)
- Filtros opcionais: `email`, `role` (`USER`/`ADMIN`), `active` (`true`/`false`)
