# API

Os formatos das rotas do observer são contratos do repo [`contracts`](https://github.com/Pitaiya/contracts), enviados como JSON.

## Rotas do observer

| Rota | Autenticação | Entrada | Saída |
| --- | --- | --- | --- |
| `POST /v1/enrollments` | token de uso único | `enrollment-request` | 201 `credentials-response`, com `api_key` |
| `POST /v1/renewals` | requisição assinada | `renewal-request` | 200 `credentials-response`, sem `api_key` |

A assinatura é o contrato `request-signature`, com audiência `ms-provider`.

## Rotas administrativas

Usam `Authorization: Bearer <PITAIYA_ADMIN_TOKEN>`. São provisórias, até existir quem cadastre empresas (provavelmente o `web-app`).

| Rota | Corpo |
| --- | --- |
| `POST /admin/v1/companies` | `{"id": "acme", "name": "Acme"}` |
| `POST /admin/v1/companies/{id}/activate` e `/deactivate` | vazio |
| `POST /admin/v1/companies/{id}/enrollment-tokens` | `{"project": "shop"}` |
| `GET /admin/v1/companies/{id}/installations` | |
| `POST /admin/v1/installations/{id}/revoke` | vazio |

## Erros

`{"error": "..."}`. Falhas de autenticação (401) e de enrollment (403) não dizem o motivo; o motivo da autenticação vai para o log.
