# Modelo de ameaças inicial — M0

Ativos: código, integridade de regras/políticas, token GitHub, dependências, resultados, disponibilidade do CI e reputação. Atores: mantenedor, contribuidor externo, fornecedor comprometido e futuro consumidor.

```mermaid
flowchart LR
  PR[Código de PR não confiável] --> CI[Runner efêmero sem segredos]
  PKG[Índice de pacotes / Actions] --> CI
  CI --> LOG[Logs de qualidade]
  REV[Revisão confiável] --> MAIN[main protegida por administração]
```

Fronteiras: PR/runner, fornecedor/runner e revisão/main. No M0 nenhum resultado promove deploy nem aprova vulnerabilidades.

| STRIDE / abuso | Risco | Controle verificável | Residual |
|---|---|---|---|
| Spoofing / relatório forjado | Origem falsa | IDs são apenas dados; CLI responde contract_only | Autenticação futura M2/projeto 02 |
| Tampering / política alterada | Evasão do gate | CODEOWNERS e ADR 0002 | Rulesets dependem de administrador |
| Repudiation / alteração sem evidência | Perda de rastreabilidade | PRs, commits e lock versionados | Logs dependem da retenção GitHub |
| Information disclosure | Segredo em erro | Mensagem genérica; teste da CLI; sem snippets no contrato | Texto arbitrário ainda precisa redação M1 |
| Denial of service | JSON gigante, CI preso | Leitura limitada a 2 MiB; timeout de 10 min | Profundidade JSON/extremos semânticos em M1 |
| Elevation of privilege | PR executado com token de escrita | contents:read, sem segredos, sem pull_request_target | Dependências executam no runner isolado |
| Supply chain | Pacote/Action adulterado | Lock/hashes, SHA verificado, revisão de atualização | Índice/bootstrap e imagens do runner confiados |

Testes defensivos usam somente fixtures locais. Sem DAST, infraestrutura, Docker socket ou execução de alvos externos. Atualizar este documento ao introduzir cada fronteira futura.
