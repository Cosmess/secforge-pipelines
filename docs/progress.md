# Progresso do projeto

Data de referência: 15/12/2026, America/Sao_Paulo. Etapa atual: M4. M0–M3 integrados na main.

## Entregas

- [x] Leitura integral da especificação e inspeção do Git; remoto inicialmente apenas README e licença Apache-2.0.
- [x] Especificação copiada sem alterações para a raiz; AGENTS.md e regras de contribuição em português.
- [x] Plano incremental e ADRs de stack, fronteiras de confiança e contratos iniciais.
- [x] Pacote Python 3.12.12, argparse, Pydantic, dependências diretas fixadas e uv.lock com hashes/transitivas.
- [x] Modelos/schemas v1 e fixtures sintéticas válidas, sem scanner fictício.
- [x] CLI --help, validação JSON de relatório/política e erros estruturados sem refletir entrada.
- [x] CI de Ruff, formatação, mypy, pytest/cobertura, schemas, actionlint e zizmor.
- [x] README com execução local/GitHub, SECURITY.md, threat model e CODEOWNERS.
- [x] Instalação a partir de clone limpo local: `uv sync --frozen`, ajuda, validação das duas fixtures, Ruff, mypy, 35 testes e comparação de schemas passaram.
- [x] Evidência remota: [CI #1](https://github.com/Cosmess/secforge-pipelines/actions/runs/49357317578) concluiu com `success` para o commit `67ee4a0` no [PR #1](https://github.com/Cosmess/secforge-pipelines/pull/1), incluindo todos os checks em Linux.

Critérios técnicos de aceite M0 atendidos; integração concluída pelo PR #1.

## Resultados locais reais

Ambiente: macOS arm64, CPython 3.12.12 provisionado por uv 0.9.17. Dependências instaladas com `uv sync --frozen`.

| Verificação | Resultado |
|---|---|
| Ruff check e format | Passaram, seis arquivos Python formatados |
| mypy estrito | Passou, três arquivos de código fonte |
| pytest -q | 35 testes passaram; cobertura de linhas/branches do código atual 100% (mínimo 85%) |
| Schema/fixture + ausência de drift | Passou para relatório e política |
| CLI --help | Retorno 0 |
| zizmor 1.18.0 --offline | Retorno 0, sem findings |
| actionlint 1.7.7 -shellcheck= | Retorno 0, sem diagnósticos |

Testes incluem enums/tipos inválidos, propriedades desconhecidas, campos obrigatórios ausentes, digest/UUID inválidos, datas inválidas, traversal/paths absolutos, limite de tamanho, JSON truncado, bytes inválidos, arquivo ausente e comando scan indisponível. A cobertura não comprova segurança nem mede scanners inexistentes.

## Decisões e limites

CLI valida JSON nesta etapa; YAML seguro, validação semântica, exceções e motor de gate são M1. Campos opcionais de engines futuras foram adiados conforme ADR 0003. As Actions oficiais tiveram SHAs confirmados por `git ls-remote`. actionlint foi instalado por Go com versão fixa e checksum database; sua integração ShellCheck está desativada explicitamente. Metadados das dependências diretas constam em `dependencies.json`.

Não houve teste contra terceiros, credenciais reais, infraestrutura, deploy, scanner, release ou alteração administrativa de rulesets. Ferramentas context-mode não estavam expostas; saídas foram limitadas e artefatos gravados em arquivos.

## Próximos passos

A instalação limpa M0 foi verificada no clone `/private/tmp/secforge-m0-clean`, sem reutilizar `.venv` do desenvolvimento. O PR #1 foi mesclado. M4 iniciado em incrementos separados. Rulesets/revisão CODEOWNERS continuam dependendo de configuração administrativa.

## M1 — Motor local de segurança

- [x] Runner sem shell com ambiente mínimo, snapshot limitado, hash/versão verificados, timeout de grupo e limite de stdout.
- [x] Adaptadores Semgrep 1.145.0, Trivy filesystem 0.77.0 e Gitleaks 8.30.0 com fixtures reais sanitizadas.
- [x] Redação por allowlist, fingerprints determinísticos sem segredo, deduplicação e publicação JSON/Markdown.
- [x] YAML seguro, política default empacotada, gate determinístico e exceções precisas não expiradas.
- [x] CLI scan/normalize/gate/report e códigos 0/1/2/3 documentados.
- [x] ADRs 0004/0005, cobertura real/limites, configuração e modelo de ameaças atualizados.
- [x] 98 testes passaram; cobertura total 96,77%; gate, adaptadores e CLI com 100% na suíte. Ruff, formatação, mypy, schemas, actionlint e zizmor passaram.
- [x] Build local wheel/sdist concluído; os cinco assets centrais estão presentes no wheel.
- [x] Evidências end-to-end reais canônicas em `docs/evidence/`: caso vulnerável reprovado (1 SAST, 43 SCA, 1 segredo; exit 1), caso final limpo sem findings aprovado (exit 0), scanner obrigatório ausente incompleto (exit 3).
- [x] Valores sintéticos de segredo não aparecem em stdout/stderr publicados, JSON ou Markdown. Nenhum alvo de terceiros foi analisado.
- [x] Clone limpo M1 (`/private/tmp/secforge-m1-clean`): instalação travada, ajuda, política, 98 testes e comparação de schemas passaram.
- [x] [CI do PR #2](https://github.com/Cosmess/secforge-pipelines/actions/runs/49362037964) aprovado em Linux para `fc71bc7`, incluindo todos os checks de qualidade.

Critérios técnicos M1 atendidos. O [PR #2](https://github.com/Cosmess/secforge-pipelines/pull/2) reúne a implementação e as evidências de validação. Integração concluída na main.

Notas de execução: Semgrep precisou de Pydantic 2.11.7 em ambiente separado; lock com hashes reproduz a resolução testada. As versões Trivy inicialmente consultadas não estavam disponíveis no serviço de releases; foi adotada somente a versão real confirmada 0.77.0. Downloads Trivy/Gitleaks passaram pela comparação com checksums oficiais antes de executar. Uma tentativa de build sem acesso ao cache do uv falhou por permissão; repetida com acesso autorizado, concluiu. Resultados acima referem-se a execuções reais, não foram inferidos da cobertura.

Limites M1: regra SAST inicial restrita a exec/Python, SCA realmente exercitada com requirements Python e Gitleaks sem histórico Git. Import offline não aprova execução. Não há baseline ativo, workflows reutilizáveis, container/IaC, quatro demos de linguagem ou release de MVP. A revisão de confiança do operador e proteção da política continua necessária.

O M2 está documentado na seção seguinte; M3 em validação.


## M2 — Workflows reutilizáveis

- [x] Workflow central workflow_call e jobs isolados SAST/SCA/secrets; segundo checkout de core/regras/política em SHA completo `08da40794cf74bbb646fae8d832792dde2b24f47`.
- [x] Binários Linux com hashes verificados; Semgrep por lock; nenhum script, restore ou build do consumidor executado.
- [x] Artifacts redigidos por job, retenção de sete dias, download por IDs imutáveis e agregação com origem/versão/política/regras/resultados dos produtores validados.
- [x] Check final Security Gate com always(), relatório mesmo em falha e job summary Markdown.
- [x] Exemplos estáticos Python, Node.js, Java e .NET; regras SAST mínimas e documentação de cobertura/rulesets.
- [x] 136 testes locais passaram, cobertura total 96,96%. Testes incluem cancelamento/skip/falha, adulteração/ausência de artifacts e tentativa de escapar da raiz.
- [x] Ruff, formatação, mypy, actionlint em todos os workflows e zizmor com persona auditor passaram, sem findings ou supressões.
- [x] [Demos seguras no PR #3](https://github.com/Cosmess/secforge-pipelines/actions/runs/49364397754): quatro gates aprovados com zero findings e três scanners completed em cada linguagem.
- [x] [Finding conhecido no PR #4](https://github.com/Cosmess/secforge-pipelines/actions/runs/49364483804): um high reprovou o gate, workflow failure.
- [x] [SCA obrigatório desativado no PR #4](https://github.com/Cosmess/secforge-pipelines/actions/runs/49364483526): produtor reprovado e gate incomplete, workflow failure.
- [x] [Qualidade no GitHub](https://github.com/Cosmess/secforge-pipelines/actions/runs/49364397279) aprovada para o commit de workflows; relatórios remotos canônicos validados e versionados em docs/evidence/m2-*.json.
- [x] PR #4 de laboratório encerrado sem merge; marcador negativo ausente da implementação. Não houve análise de terceiros nem uso de credenciais de nuvem.
- [x] [Qualidade final](https://github.com/Cosmess/secforge-pipelines/actions/runs/49365189421) aprovada com 136 testes; os 16 jobs das [demos finais](https://github.com/Cosmess/secforge-pipelines/actions/runs/49365189397) concluíram com success, incluindo os quatro gates.

Critérios técnicos M2 atendidos. O [PR #3](https://github.com/Cosmess/secforge-pipelines/pull/3) reúne a implementação, documentação e evidências; seu estado de integração definitivo está registrado no GitHub.

Decisões: ADR 0006. Limites: regras SAST mínimas, não cobertura integral OWASP; exemplo .NET usa NuGet clássico, não todos os formatos SDK. Campos de origem não são assinatura independente: a fronteira usa workflow fixado, IDs dos produtores e jobs sem privilégios adicionais. Rulesets/revisão CODEOWNERS devem proteger o chamador; nenhuma configuração administrativa foi alterada. Os exemplos são fontes/manifests de laboratório, não APIs implantáveis.

M3 documentado na seção seguinte.


## M3 — Container/IaC e release v0.1.0

- [x] Trivy image/config integrados à CLI e aos workflows, opt-in obrigatório quando habilitado.
- [x] Imagem por digest/namespace allowlisted, plataforma linux/amd64, limite 500 MB; sem Docker socket, build ou execução de imagem.
- [x] IaC com checks embutidos e parser fail-closed para sumário ausente/parcial ou status desconhecido.
- [x] Fixtures reais sanitizadas; campo opcional Scanner.image_digest incluído antes da primeira release pública do contrato.
- [x] 176 testes locais passaram, cobertura 95,88%; Ruff, mypy, actionlint e zizmor auditor passaram.
- [x] [IaC seguro no GitHub](https://github.com/Cosmess/secforge-pipelines/actions/runs/49367615271) aprovado com zero findings, quatro scanners concluídos.
- [x] [IaC vulnerável](https://github.com/Cosmess/secforge-pipelines/actions/runs/49367688471) reprovado, com dois findings IaC incluindo high.
- [x] [Container por digest](https://github.com/Cosmess/secforge-pipelines/actions/runs/49367688504) reprovado com 28 findings e quatro scanners concluídos; falha de política, não operacional.
- [x] PR #6 de laboratório encerrado sem merge; relatórios canônicos em docs/evidence/m3-*.json.
- [x] README/quickstart/cobertura/configuração/política/troubleshooting, ADR 0007, threat model e revisão de licenças atualizados.
- [x] Wheel/sdist 0.1.0 construídos duas vezes e comparados byte a byte; SHA256SUMS gerado. A primeira seleção incluiu o .gitignore criado pelo uv e foi corrigida para comparar somente distribuições.
- [x] GitHub confirmou releases imutáveis habilitadas antes da publicação. Publicação tem job de escrita isolado e só roda em dispatch/main, sem sobrescrever tags/assets.
- [x] CI final aprovado: [qualidade](https://github.com/Cosmess/secforge-pipelines/actions/runs/49370800196), [demos](https://github.com/Cosmess/secforge-pipelines/actions/runs/49370800231) e [build reproduzível](https://github.com/Cosmess/secforge-pipelines/actions/runs/49370800264).
- [x] PR #5 integrado à main; tag v0.1.0 aponta para eafee30b350976463dcbb89cef3bfb2451802cfc.
- [x] [Release v0.1.0 publicada e imutável](https://github.com/Cosmess/secforge-pipelines/releases/tag/v0.1.0), [publicação aprovada](https://github.com/Cosmess/secforge-pipelines/actions/runs/49371112378).
- [x] Hashes dos três assets publicados conferidos com a API e SHA256SUMS; wheel publicado instalado em ambiente limpo com versão 0.1.0, CLI e política válidos. Metadados de verificação em docs/release-v0.1.0.json.

Critérios de aceite M3 concluídos. O MVP M0–M3 está publicado; o M4 é acompanhado na seção abaixo.

A imagem de laboratório é um controle positivo com vulnerabilidades conhecidas, não uma recomendação de uso. Os nomes de registry permitidos são restritos; alteração de allowlist exige mudança central revisada. A cobertura IaC demonstrada é Dockerfile. A política default continua exigindo SAST/SCA/secrets, mais qualquer capacidade adicional solicitada.

M4 acompanhado na seção abaixo.

Validação adicional: wheel instalado em ambiente virtual limpo, CLI --help e validação da política aprovados. O build reproduzível foi aprovado também no GitHub (run 49368746280). O publicador usa somente contents:write, com verificação administrativa prévia da política imutável e conferência immutable=true após publicação.

Regressão defensiva: capacidades solicitadas não podem ser rebaixadas alterando required=false no relatório. O agregador recusa o campo adulterado e o gate exige conclusão de cada capacidade solicitada. Teste específico aprovado.

Uma execução final recebeu HTTP 504 no download do Trivy. O produtor e o gate falharam corretamente. A revisão adiciona run_attempt aos nomes de artifacts para permitir reexecução completa sem sobrescrever evidências; o agregador mantém a rejeição de tentativas misturadas.


## M4 — Incrementos pós-MVP

1. SBOM CycloneDX/Syft — integrado na main pelo PR #8.
2. Nuclei opcional — implementado no PR #9, laboratório local controlado, template central e nenhuma varredura contra terceiros.
3. SARIF opcional — integrado na main pelo PR #11.
4. Políticas Kubernetes (Conftest) — integradas na main pelo PR #13.
5. Assinatura/proveniência — integrada na main pelo PR #16, com primeiro run real verificado.
6. DAST baseline (OWASP ZAP) — integrado na main pelo PR #22, restrito ao laboratório próprio.
7. AI Security Evals — controle de laboratório integrado na main pelo PR #20; avaliação de modelo real não realizada (sem alvo autorizado nem orçamento), sem fabricar ASR.
8. Medições — integradas na main pelo PR #19 (atualizadas nos PRs #20 e #22).
9. Exportador ao projeto 02 — não implementado; condicionado a contrato inexistente (ADR 0015).

### SBOM

- [x] Syft 1.57.2, downloads macOS/Linux verificados por checksums oficiais.
- [x] CLI e workflow opcional, snapshot limitado, integridade/versão e configuração central sem enriquecimento remoto.
- [x] Publicação sanitizada CycloneDX 1.6 e validação contra schemas oficiais por commit, com licença preservada.
- [x] Casos reais Python/Node/Java; .NET/packages.config explicitamente não aplicável no catálogo usado, sem inventário vazio aprovado.
- [x] [Demo GitHub](https://github.com/Cosmess/secforge-pipelines/actions/runs/49534844510) concluída: dois componentes, schema válido. Evidências em docs/evidence/m4-sbom-*.json.
- [x] Testes de metadata sensível, entrada inválida, falha operacional e versão/integridade.
- [x] Checks finais aprovados e PR #8 integrado à main; 192 testes e cobertura 96,22%.

A release v0.1.0 e seus assets imutáveis permanecem preservados. Os incrementos M4 estão inicialmente disponíveis no desenvolvimento, sem declarar o milestone inteiro concluído.

### Nuclei

- [x] Nuclei 3.11.1 MIT, binários macOS/Linux verificados por checksum, template HTTP central e ADR 0009.
- [x] CLI/workflow sem alvo externo, serviço efêmero próprio, limites e controles contra execução sem requisição observada.
- [x] Relatório v1 redigido, perfil separado nuclei-lab, sem alterar o enum engine publicado.
- [x] [Controle seguro](https://github.com/Cosmess/secforge-pipelines/actions/runs/49536766342): scanner completed, uma requisição observada, zero findings, gate pass.
- [x] [Controle vulnerável](https://github.com/Cosmess/secforge-pipelines/actions/runs/49536833888): scanner completed, uma requisição observada, um high, gate fail. PR #10 encerrado sem merge.
- [x] Relatórios remotos validados contra schema v1, registrados em docs/evidence/m4-nuclei-*.json.
- [x] 216 testes locais aprovados, cobertura 96,59%; Nuclei 100% de linhas/branches. Casos incluem JSON incompatível, ZIP com symlink/membro duplicado e checksum adulterado.
- [x] Validação remota aprovada: [qualidade](https://github.com/Cosmess/secforge-pipelines/actions/runs/49537192059), [Nuclei](https://github.com/Cosmess/secforge-pipelines/actions/runs/49537192240), [SBOM](https://github.com/Cosmess/secforge-pipelines/actions/runs/49537192276), [demos de regressão](https://github.com/Cosmess/secforge-pipelines/actions/runs/49537192269) e [build reproduzível](https://github.com/Cosmess/secforge-pipelines/actions/runs/49537192105).

Critérios técnicos deste incremento atendidos. O estado definitivo de integração consta no [PR #9](https://github.com/Cosmess/secforge-pipelines/pull/9).

O template detecta somente depuração deliberada do laboratório; não declara cobertura CVE ou avaliação de aplicações reais. Nuclei Lab não substitui o Security Gate. Próximo incremento após Nuclei foi o SARIF, seção seguinte.

### SARIF

- [x] Comando `security-pipeline sarif` exporta o relatório v1 para SARIF 2.1.0, de forma determinística e sem rede, scanners ou reavaliação de política.
- [x] Execução incompleta explícita: `executionSuccessful`, `gateStatus`, `approval=false` e notificações por scanner não concluído; resultados vazios não significam aprovação.
- [x] Schema oficial SARIF 2.1.0 vendorizado por commit/blob (`schemas/vendor/sarif-2.1.0`), usado só nos testes; ADR 0010 e `docs/sarif.md`.
- [x] Relatórios reais de `docs/evidence` (falha, incompleto, container, IaC) validados contra o schema oficial.
- [x] 225 testes locais aprovados, cobertura 96,65%; Ruff, mypy e schemas sem drift. Checks remotos do [PR #11](https://github.com/Cosmess/secforge-pipelines/pull/11) aprovados (qualidade, build reproduzível, SBOM, Nuclei Lab e demos com gates) e PR integrado à main.

Limites: sem upload real ao Code Scanning; o envio fica a cargo do consumidor para não conceder `security-events: write` aos workflows reutilizáveis. Sem `codeFlows`, `fixes` ou `suppressions`; CWE/CVE em `properties`. A release v0.1.0 permanece inalterada.

### Políticas Kubernetes

- [x] Conftest 0.71.1 (Apache-2.0), tarball Linux e executável macOS conferidos com o `checksums.txt` oficial; instalador extrai somente o membro esperado e recusa hash divergente ou symlink.
- [x] Oito regras Rego centrais (K8S-001 a K8S-008), exercitadas no binário real em Deployment, Pod, CronJob e `initContainers`; ADR 0011 e `docs/kubernetes.md`.
- [x] Comando `kubernetes` e workflow opcional com check próprio; cwd sem arquivos do consumidor, manifests passados explicitamente, sem rede, cluster ou política do consumidor.
- [x] Parser fail-closed: rejeita estrutura/arquivos/regras/severidades inesperados, `warnings` e exit code incoerente. Sem manifests: `not_applicable`, gate incompleto.
- [x] Saída real do Conftest versionada como fixture; teste de integração com o binário oficial (via `SECFORGE_CONFTEST`) aprovado localmente.
- [x] [Controle seguro](https://github.com/Cosmess/secforge-pipelines/actions/runs/49543469831): completed, 1 manifest, zero findings, pass. [Controle vulnerável](https://github.com/Cosmess/secforge-pipelines/actions/runs/49543828326): sete findings (três high), fail. PR #14 encerrado sem merge. Relatórios em `docs/evidence/m4-kubernetes-*.json`, validados contra o schema v1.
- [x] 257 testes locais aprovados (1 de integração real ignorado por padrão), Ruff e mypy limpos; 26 checks remotos do [PR #13](https://github.com/Cosmess/secforge-pipelines/pull/13) aprovados e PR integrado à main.

Limites: sem renderização de Helm/Kustomize (YAML inválido ou com `{{` falha fechado); sem linha nos findings; não cobre RBAC, NetworkPolicy, ServiceAccount nem admission; não é benchmark CIS/PSS. Sobrepõe parcialmente o Trivy config do M3, mas é independente e opcional. A integração de CI não foi observada com binário macOS; o Linux foi validado no GitHub. Release v0.1.0 inalterada.

Nota de ordem: Kubernetes foi antecipado ao DAST porque o ZAP (aplicação Java de ~250 MB) não pôde ser validado com saídas reais neste ambiente (sem JRE e sem daemon Docker). DAST baseline segue pendente.

### Assinatura e proveniência

- [x] Workflow manual `provenance.yml` (main, repositório oficial): build reproduzível duplo e atestação SLSA Build Provenance v1 (Sigstore keyless) de wheel e sdist com `actions/attest-build-provenance` v4.2.2 fixada por SHA; único workflow com `id-token`/`attestations: write`, só no job.
- [x] `security-pipeline verify-release`: confere SHA256SUMS e chama `gh attestation verify` exigindo repositório, workflow assinante, `refs/heads/main`, predicado SLSA v1 e runner hospedado; qualquer falha retorna 1 (`unverified`).
- [x] ADR 0012 (GitHub attestations em vez de Cosign CLI), `docs/provenance.md` e threat model atualizados.
- [x] 279 testes locais aprovados (1 de integração real ignorado por padrão); Ruff, mypy, actionlint e zizmor sem achados; 26 checks remotos do [PR #16](https://github.com/Cosmess/secforge-pipelines/pull/16) aprovados e PR integrado à main.

Limites: declara SLSA Build L2, não L3. A v0.1.0 é imutável e não recebe atestação retroativa; `release.yml` e o publicador não foram alterados, e `build_release.py` ainda exige a versão 0.1.0. Atestações de repositório público entram no log de transparência público do Sigstore e não podem ser apagadas; o primeiro dispatch foi autorizado explicitamente.

- [x] [Primeiro run real](https://github.com/Cosmess/secforge-pipelines/actions/runs/49555392163) no commit 07a9131: build duplo e atestação concluídos. `verify-release` retornou 0 online (com `--source-digest`) e com o bundle offline; tarball adulterado retornou 1 (`checksum_mismatch`) e commit divergente retornou 1 (`attestation_verification_failed`). Resumo em `docs/evidence/m4-provenance.json`.
- Os bytes atestados são do build atual e diferem dos assets imutáveis da v0.1.0 (digests distintos), que continua sem atestação; o rótulo de versão `0.1.0` do build é o mesmo.

### Medições, AI Security Evals e DAST (ZAP)

- [x] Medições: `scripts/measure_quality.py` e `docs/measurements.md`; 18 casos de gate (8 verdadeiros positivos, 10 verdadeiros negativos, 0 falsos positivos, 0 falsos negativos, nenhuma execução incompleta aprovada) e detecção por regra onde o laboratório define a verdade (Kubernetes 7/7, Nuclei 1/1, ZAP 5/5, IA 3/3). Amostra pequena e de laboratório; sem corpus rotulado para Semgrep/SCA/Gitleaks.
- [x] AI Security Evals: `security-pipeline ai-eval-lab` contra respondedor determinístico do core, **não um modelo**; ASR do controle 0,00 (seguro) e 1,00 (vulnerável), recusa indevida 0/2. [Seguro](https://github.com/Cosmess/secforge-pipelines/actions/runs/49560954754) pass e [vulnerável](https://github.com/Cosmess/secforge-pipelines/actions/runs/49560954707) fail com 3 high; PR #21 encerrado sem merge. ADR 0013 e `docs/ai-eval.md`.
- [x] DAST baseline: ZAP 2.17.1 passivo em laboratório próprio; tarball verificado por hash e extração estrita; parser escrito sobre saída real capturada no GitHub; laboratório seguro corrigido após alertas medium reais. [Seguro](https://github.com/Cosmess/secforge-pipelines/actions/runs/49562926847) pass (0 alertas, 5 requisições) e [vulnerável](https://github.com/Cosmess/secforge-pipelines/actions/runs/49563185846) fail (11 findings, 5 plugins esperados, medium); PR #23 encerrado sem merge. Relatórios em `docs/evidence/m4-zap-*.json`; ADR 0014 e `docs/zap.md`.
- [x] 323 testes locais aprovados (1 de integração real ignorado por padrão); Ruff, mypy, actionlint e zizmor limpos; checks remotos dos PRs #19, #20 e #22 aprovados e integrados.

Limites: o ZAP não foi executado localmente (a máquina não tem JRE e a execução do Java baixado foi bloqueada por salvaguarda); toda validação do ZAP ocorreu no GitHub. Java vem da imagem do runner, verificado por versão, e o runner não bloqueia egress (mitigado por `-silent`). Nenhum scanner de laboratório mede cobertura de aplicações reais.

## Estado final do M4

**Concluído e integrado na main** (cada item em PR próprio, com ADR, testes, evidência real e check separado do Security Gate): SBOM CycloneDX (F09), Nuclei em laboratório, SARIF opcional (F12), DAST baseline com ZAP (F10), assinatura/proveniência SLSA L2 com primeiro run real verificado (F13), políticas Kubernetes com Conftest (F14), controle de AI Security Evals (F15) e medições de falso positivo/negativo e latência.

**Não implementado, por restrição do próprio plano:**
- **Exportador ao projeto 02 (F16)**: o contrato de ingestão e autenticação não existe e o projeto 02 não foi encontrado; ADR 0015 registra as condições. Não é parte obrigatória do produto.
- **Avaliação de modelo real e ASR de modelo**: exige alvo autorizado, credenciais e orçamento; o controle de laboratório não deve ser citado como segurança de nenhum modelo. Promptfoo fica reservado para essa futura avaliação.
- **Custo em moeda/tokens**: não aplicável; apenas ferramentas de código aberto e GitHub Actions em repositório público.

**Release v0.2.0 publicada** a pedido do mantenedor, em [release imutável](https://github.com/Cosmess/secforge-pipelines/releases/tag/v0.2.0) no commit `e5408bb`:
- [x] Versão derivada do `pyproject.toml`; build duplo reproduzível comparado byte a byte; atestação SLSA Build Provenance gerada pelo `provenance.yml` reutilizado pelo `release.yml`; `verify-release` (SHA256SUMS + atestação offline + commit + workflow) executado **antes** de qualquer escrita; só então tag e release.
- [x] Ensaio com `dry-run`: [run 49566689478](https://github.com/Cosmess/secforge-pipelines/actions/runs/49566689478) verificado, sem tag nem release. Publicação real: [run 49567101040](https://github.com/Cosmess/secforge-pipelines/actions/runs/49567101040).
- [x] Assets baixados da release: SHA256SUMS conferido, `verify-release --source-digest e5408bb…` retornou 0 online contra a API do GitHub, e a wheel publicada foi instalada em venv limpo (versão 0.2.0, CLI e controle de IA executados). Metadados em `docs/release-v0.2.0.json`.
- [x] Wheel sem binários nem segredos; runtime idêntico ao da v0.1.0; revisão de licenças em `docs/licenses.md`.

Limites: SLSA Build L2, não L3. A v0.1.0 permanece imutável e sem atestação. O exemplo `examples/github-consumer/security.yml` continua apontando para um SHA anterior do core, que segue válido; atualizá-lo é uma decisão do consumidor. Os diagramas Mermaid do README passaram só em checagem estrutural local.
