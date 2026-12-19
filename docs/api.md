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

## Rotas das pessoas

Existem só com `PITAIYA_FIREBASE_PROJECT`. Usam `Authorization: Bearer <ID token do Firebase>` e aceitam o navegador apenas das origens de `PITAIYA_WEB_ORIGINS`. A descrição em OpenAPI fica no `contracts`.

| Rota | Quem | Corpo | Saída |
| --- | --- | --- | --- |
| `GET /v1/organizations` | qualquer pessoa | | as organizações dela, com o papel |
| `POST /v1/organizations` | qualquer pessoa, que vira dona | `{"id", "name"}` | 201. A organização nasce **inativa** |
| `GET /v1/organizations/{id}/members` | membros | | membros |
| `POST /v1/organizations/{id}/invitations` | donos | `{"email", "role": "owner" ou "member"}` | 201 com `invitation_token` e `expires_at` |
| `GET /v1/invitations/{token}` | a pessoa do e-mail convidado | | `{"organization": {"id", "name"}, "role", "invited_by", "members", "expires_at"}`; para outra pessoa ou token desconhecido, 404; vencido, 409 |
| `POST /v1/invitations/accept` | a pessoa do e-mail convidado | `{"invitation_token"}` | `{"organization_id"}` |
| `DELETE /v1/organizations/{id}/members/{uid}` | donos; qualquer membro para sair | | 204; 409 para o último dono |

Quem não é membro recebe 404.

## Erros

`{"error": "..."}`. Falhas de autenticação (401) e de enrollment (403) não dizem o motivo; o motivo da autenticação vai para o log.
