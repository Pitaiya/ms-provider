# ms-provider

Registra as empresas e as pessoas delas, emite os certificados e as chaves de API dos observers e autentica as requisições deles.

## Estado

Primeira versão das regras, da API HTTP e do banco (`certdb`, PostgreSQL). Ainda não foi implantado em lugar nenhum.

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
| `DATABASE_URL` | conexão do PostgreSQL (segredo). As migrações rodam ao iniciar |
| `PITAIYA_STORE` | `memory` no lugar do banco, só para desenvolvimento: perde tudo ao reiniciar |
| `PITAIYA_FIREBASE_PROJECT` | id do projeto no Firebase. Sem ele, as rotas das pessoas não existem |
| `PITAIYA_WEB_ORIGINS` | origens, separadas por vírgula, que podem chamar as rotas das pessoas pelo navegador |
| `PORT` | opcional, padrão `8080` |

O [`.env.example`](.env.example) lista os nomes. Os que estão acima da linha `local` precisam existir no Infisical, em `qa` e `prod`, sem sobra; o workflow `Vault` confere.

Defina `DATABASE_URL` **ou** `PITAIYA_STORE=memory`, não os dois. Com isso, `go run .` sobe a API.

## Container

A imagem busca os segredos no Infisical ao subir quando recebe a identidade de máquina:

| Variável | Conteúdo |
| --- | --- |
| `INFISICAL_UNIVERSAL_AUTH_CLIENT_ID` | id da identidade de execução |
| `INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET` | segredo da identidade de execução |
| `INFISICAL_ENV` | `qa` ou `prod` |

Sem a identidade, o container usa as variáveis que recebeu:

```
docker build -t ms-provider .
docker run -p 8080:8080 --env-file <arquivo> ms-provider
```

## Verificar

```
go test ./...
```

Os testes do banco só rodam com `PITAIYA_TEST_DATABASE_URL` apontando para um PostgreSQL descartável; cada teste cria e apaga o seu próprio schema. Na CI eles são obrigatórios.

A API está em [docs/api.md](docs/api.md).
