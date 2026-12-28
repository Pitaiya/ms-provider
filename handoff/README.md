# Handoff do ms-provider

## Escopo

Tudo que é autenticação do observer: cadastro de empresas, emissão e renovação de certificados, chaves de API, revogação e verificação das requisições. Também vai distribuir o observer (manifesto de instalação com o token de enrollment).

## Decisões

- **Assinatura por requisição, sem mTLS** (2026-12-02): o Render e a Cloudflare encerram o TLS antes da aplicação. Formato no contrato `request-signature`.
- **Autoridade certificadora própria.** A chave da CA vem de variável de ambiente (gerenciador de segredos), nunca do banco nem do repositório.
- **A identidade é definida aqui.** Nada do CSR é copiado além da chave pública. Só ECDSA P-256.
- **Uma chave de API por instalação**, mostrada uma única vez. Só o hash é guardado.
- **Token de enrollment de uso único**, válido por 24 horas.
- **PostgreSQL** (`certdb`), com migrações embutidas em `internal/pgstore/migrations`, aplicadas ao iniciar. Uma migração publicada não é editada.
- **Certificado de 7 dias**, com renovação sugerida a partir do 5º e sempre com chave nova. Revogar a instalação ou desativar a empresa corta o acesso na hora, porque a verificação consulta o estado.

- **Segredos no Infisical**, buscados pelo `entrypoint.sh` quando o container sobe. O `.env.example` é o contrato de nomes: variável nova entra nele e no cofre.

## Contas de pessoas (decidido em 2026-12-02; organizações, membros e convites implementados)

- Pessoas entram com e-mail e senha pelo **Firebase Auth**, pelos apps do `twig`.
- Organizações, membros e papéis (dono e membro; uma pessoa pode estar em várias) ficam aqui, em um módulo separado do que cuida dos observers. A organização é a "empresa" de hoje.
- O serviço confere o token do Firebase e responde aos outros serviços o que a pessoa pode fazer.
- As rotas administrativas com token fixo não podem ser chamadas pelo navegador.
- A API dessas contas será descrita em OpenAPI no `contracts`.

## Escolhas das contas, a confirmar

- Organização criada por uma pessoa nasce **inativa**: o cadastro é aberto, então instalar observer espera a ativação pelo admin.
- Convite é um token de uso único, válido por 7 dias e preso ao e-mail. Não há envio de e-mail, e o e-mail não precisa estar verificado.
- O token do Firebase é conferido sozinho: pessoa desativada mantém acesso até ele vencer (no máximo 1 hora).
- Falta limitar quantas organizações e convites uma pessoa cria.

## Pendências

- Onde hospedar o PostgreSQL e implantar o serviço; backup do banco.
- Limpeza dos tokens de enrollment vencidos.
- Como o `ms-vigilant` verifica as requisições: rota de verificação aqui ou pacote compartilhado. O repo dele ainda não existe; quem cria é a pessoa dona deste repo.
- Quem cadastra empresas e como o plano pago e seus limites entram.
- Limite de requisições no enrollment.
- Manifesto de instalação do observer.
- Rotação da CA.
- Os prazos acima são propostas.

## Onde começar

`internal/provider` (regras), `internal/ca` (certificados), `internal/pgstore` (banco; todo `Store` roda `internal/storetest`), `internal/signing` (assinatura, com o vetor em `testdata/`) e `internal/api` (HTTP).
