# ms-provider

Registra as empresas, emite os certificados e as chaves de API dos observers e autentica as requisições deles.

## Estado

Primeira versão das regras e da API HTTP. **Ainda não pode ir para produção:** o estado fica só em memória e se perde ao reiniciar. Falta o banco (`certdb`, Postgres).

## Rodar localmente

Gere uma autoridade certificadora de desenvolvimento numa pasta fora do repositório:

```
go run . new-ca <pasta>
```

Variáveis de ambiente:

| Variável | Conteúdo |
| --- | --- |
| `PITAIYA_CA_CERT` | PEM de `ca.crt` |
| `PITAIYA_CA_KEY` | PEM de `ca.key` (segredo) |
| `PITAIYA_ADMIN_TOKEN` | token das rotas administrativas, com pelo menos 32 caracteres (segredo) |
| `PITAIYA_STORE` | `memory`, o único por enquanto |
| `PORT` | opcional, padrão `8080` |

Com elas definidas, `go run .` sobe a API.

## Verificar

```
go test ./...
```

A API está em [docs/api.md](docs/api.md).
