# Modelo de ameaças inicial — M0

## Atualização M3

Novas entradas: Dockerfiles/IaC e manifests/camadas de imagens públicas por digest. Não há execução de imagem, acesso ao socket Docker, Terraform apply ou scripts do consumidor. Imagens ficam limitadas a namespaces centrais allowlisted, SHA-256 obrigatório, plataforma linux/amd64, tamanho máximo de 500 MB e timeout. Regra IaC embutida acompanha o hash do binário Trivy; atualizações móveis estão desativadas.

Controles verificados: IaC seguro aprova; root em Dockerfile gera high e reprova; a imagem pública de referência produz 28 findings e gate fail. Parser rejeita ausência de checks, sumário parcial e status desconhecidos. Capacidade opt-in habilitada torna-se obrigatória no relatório e no agregador, inclusive em erro/download indisponível. Artifacts só carregam findings allowlisted e digest da imagem, nunca snippets/configuração bruta.

Release é uma nova fronteira privilegiada: build em job contents:read, artefatos comparados byte a byte e hasheados, IDs produzidos pelo próprio job, publicador somente em dispatch/main com contents:write isolado. O publicador verifica checksums, origem e imutabilidade; não sobrescreve tag/asset. GitHub confirmou releases imutáveis habilitadas antes da publicação. Proveniência assinada para distribuições futuras: ver `docs/provenance.md` e ADR 0012 (SLSA Build L2, workflow isolado com `id-token`/`attestations` somente no job).

Riscos residuais: vulnerabilidades no parser do scanner; imagem excessiva até o limite; base de vulnerabilidades variável; comprometimento do namespace/publicador; permissão administrativa para desativar políticas futuras. Os controles minimizam exposição e falham fechados, sem prometer ausência de vulnerabilidades ou autenticidade independente de todos os fornecedores.

## Atualização M2

DFD atual: PR consumidor → checkout isolado → snapshot → scanner em runner efêmero → artifact redigido imutável → agregador sem privilégios → check obrigatório/summary. Em cada runner, core/regras/política vêm de segundo checkout fixado; artifacts não fornecem código executável. Não há job de deploy ou promoção com token privilegiado.

Controles exercitados: SAST/SCA/secrets em quatro ecossistemas com zero findings (PR #3); finding high conhecido reprova e SCA obrigatório desativado fica incomplete (PR de laboratório #4, encerrado sem merge). Testes unitários adicionais cobrem cancelamento/skip/falha de produtor, origem diferente, regra/política/versão adulteradas, artifact ausente/truncado/duplicado/link e tentativa de escapar do checkout. O status importado nunca é autoridade para aprovação.

Riscos residuais: mantenedor pode retirar o chamador ou fabricar checks se rulesets não administrarem essa fronteira; o workflow não substitui controles organizacionais. IDs e campos de origem são correlação, não assinatura independente. Downloads dependem da confiança no fornecedor e nos hashes revisados. Artifacts são retidos por sete dias e nunca executados. A autenticação entre jobs usa os IDs imutáveis produzidos pelo próprio workflow na mesma execução, sem consumir runs externos.

## Atualização M1

Novos ativos: snapshot temporário, ambiente de scanners, política efetiva e relatório canônico. Novas fronteiras: operador/toolchain, consumidor/snapshot, processo/parser e relatório/gate. O runner local requer host confiável; ainda não é isolamento organizacional para PR remoto.

| Abuso M1 | Controle implementado | Evidência |
|---|---|---|
| Binário ou política do consumidor | Caminho externo, hash e versão; política central empacotada | Testes de toolchain e política sob consumidor |
| Shell injection / token herdado | Argumentos separados, sem shell, ambiente mínimo | Teste real de processo com variável sentinela ausente |
| Path traversal / symlink | Paths relativos e snapshot com O_NOFOLLOW | Testes de traversal, arquivos ocultos e links |
| JSON truncado / duplicado / gigante | Limites, parsing estrito, sem eco de entrada | Testes CLI/contratos e runner |
| Scanner parcial/ausente/timeout | Fail-closed e publicação incomplete | Evidência real scanner ausente; testes de timeout/exit/parsing |
| Segredo em artifact | Gitleaks redigido, campos allowlisted, textos fixos | Sentinelas nos testes e inspeção dos artifacts reais |
| Política/exceção/baseline fraudados | Digest coerente, mínimo obrigatório, fingerprint exato e expiração | Testes de adulteração e rejeição de baseline |
| Artifact com PASS inventado | Reavaliação sem confiar no gate recebido; import offline skipped | Testes do gate/normalize |

Riscos residuais: vulnerabilidade no próprio scanner; ambiente Semgrep adulterado além do launcher; corrida em árvore mutável (usar checkout imutável); versão da base Trivy variável; aprovações falsas em política publicada por operador comprometido; assinaturas/autenticação de artifacts ainda fora do M1. Não executar PR remoto em host com segredos. A aplicação de trust boundaries no GitHub será M2.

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

Publicação no GitHub Actions: a consulta da configuração de imutabilidade exige Administration:read, permissão que não é concedida ao publicador. A política deve ser verificada administrativamente antes do dispatch; o input booleano immutable-policy-confirmed registra essa pré-condição e o script exige seu valor verdadeiro. Após publicar, a API da release deve retornar immutable=true; caso contrário a execução falha. Não é usado token administrativo no job.
