# SecForge Pipelines

**Segurança como código para pipelines de CI/CD.** Uma biblioteca open source (Apache-2.0) que executa scanners de segurança de forma controlada, normaliza tudo em um contrato único e versionado (`security-report/v1`) e decide, de forma determinística e *fail-closed*, se um pull request pode ser integrado.

> **Versão atual: [v0.2.0](https://github.com/Cosmess/secforge-pipelines/releases/tag/v0.2.0)** (MVP v0.1.0 + M4). Requer Python 3.12; os scanners rodam em Linux/macOS (Windows nativo não é suportado).
> Nenhum resultado deste projeto comprova ausência de vulnerabilidades. Um relatório limpo significa apenas "os scanners solicitados concluíram e não encontraram nada dentro da política".

## Sumário

- [O que o projeto faz](#o-que-o-projeto-faz)
- [Funcionalidades](#funcionalidades)
- [Como funciona](#como-funciona)
- [Instalação](#instalação)
- [Uso rápido](#uso-rápido)
- [Referência da CLI](#referência-da-cli)
- [Política, gate e exceções](#política-gate-e-exceções)
- [Modelo de segurança](#modelo-de-segurança)
- [Limitações](#limitações)
- [Qualidade, evidências e documentação](#qualidade-evidências-e-documentação)
- [Roadmap e estado dos milestones](#roadmap-e-estado-dos-milestones)

## O que o projeto faz

1. **Roda scanners confiáveis** (SAST, SCA, secrets, IaC, container) sobre um *snapshot* limitado do repositório consumidor, sem executar código, scripts ou dependências dele.
2. **Normaliza** as saídas em um relatório canônico, com redação de dados sensíveis, fingerprints estáveis e deduplicação.
3. **Aplica um gate determinístico**: política confiável + exceções com expiração. Falha de scanner obrigatório *nunca* vira sucesso.
4. **Publica** JSON e Markdown, e opcionalmente SBOM, SARIF, relatórios de Kubernetes, DAST/IA em laboratório e proveniência assinada das distribuições.

```mermaid
flowchart LR
    A["Pull request<br/>no repositório consumidor"] --> B["Workflows reutilizáveis<br/>do SecForge"]
    B --> C["Scanners<br/>Semgrep, Trivy, Gitleaks"]
    C --> D["Relatório canônico<br/>security-report/v1"]
    D --> E{"Security Gate<br/>política + exceções"}
    E -->|"aprovado"| F["Merge liberado"]
    E -->|"reprovado ou incompleto"| G["Merge bloqueado"]
    D -.-> H["Exportações opcionais<br/>Markdown, SARIF"]
```

## Funcionalidades

### Núcleo (obrigatório no Security Gate)

| Capacidade | Ferramenta | Versão | O que cobre |
|---|---|---|---|
| SAST | Semgrep CE | 1.145.0 | Regras próprias mínimas (execução dinâmica/de processo) para Python, Node.js, Java e .NET |
| SCA | Trivy filesystem | 0.77.0 | Manifests e lockfiles (requirements, package-lock, pom.xml, packages.config) |
| Secret scanning | Gitleaks | 8.30.0 | Diretório (sem histórico Git); saída redigida, o valor do segredo nunca é persistido |
| Normalização | core Python | — | Redação, fingerprints determinísticos, deduplicação por identidade compatível |
| Política e gate | core Python | — | Limites por severidade, exceções com expiração, exit codes estáveis |
| Relatórios | core Python | — | JSON v1 com schema versionado e Markdown sem texto livre dos scanners |
| Workflows reutilizáveis | GitHub Actions | — | Jobs isolados por scanner, agregação por IDs imutáveis de artifacts, check final estável |

### Capacidades opcionais (opt-in, cada uma com check próprio)

| Capacidade | Ferramenta | Comando | Escopo e garantia |
|---|---|---|---|
| IaC | Trivy config | `scan --iac` | Dockerfile; vira obrigatório no gate quando habilitado |
| Container | Trivy image | `scan --container-image` | Imagem por digest em namespace allowlisted, linux/amd64, até 500 MB; nunca é executada |
| SBOM | Syft 1.57.2 | `sbom` | Inventário CycloneDX 1.6 sanitizado; **não** é avaliação de vulnerabilidades |
| SARIF | core Python | `sarif` | Exporta o relatório v1 para SARIF 2.1.0 (validado contra o schema oficial); upload ao Code Scanning é do consumidor |
| Kubernetes | Conftest 0.71.1 | `kubernetes` | 8 regras Rego centrais sobre manifests estáticos; sem cluster nem rede |
| DAST (Nuclei) | Nuclei 3.11.1 | `nuclei-lab` | **Somente** o laboratório HTTP do próprio core, template central |
| DAST (ZAP) | OWASP ZAP 2.17.1 | `zap-lab` | **Somente** o laboratório do core; baseline passivo, sem varredura ativa |
| AI Security Evals | harness próprio | `ai-eval-lab` | Controle de laboratório determinístico; **não avalia modelo real** e não reporta ASR de modelo |
| Proveniência | GitHub/Sigstore | `verify-release` | Atestação SLSA Build Provenance das distribuições (nível L2) e verificação com falha fechada |
| Medições | core Python | `scripts/measure_quality.py` | Decisões de gate (falsos positivos/negativos) e latência sobre evidências reais |

Regras Kubernetes (`K8S-001` a `K8S-008`): container privilegiado, escalonamento de privilégio, execução como root, namespaces do host (`hostNetwork`/`hostPID`/`hostIPC`), volume `hostPath`, imagem sem tag imutável ou digest, capabilities perigosas (`ALL`, `SYS_ADMIN`, `NET_ADMIN`) e limite de memória ausente.

## Como funciona

### 1. Visão geral no GitHub Actions

O consumidor chama um único workflow reutilizável. Cada scanner roda em um job isolado, com `contents: read`, e um job final agrega apenas os artifacts produzidos *naquela* execução.

```mermaid
flowchart TD
    subgraph CONSUMIDOR["Repositório consumidor (não confiável)"]
        PR["Pull request"]
        CALL["security.yml<br/>chama o workflow fixado por SHA"]
    end
    subgraph CORE["Core SecForge (confiável, fixado por SHA)"]
        SAST["Job SAST<br/>Semgrep"]
        SCA["Job SCA<br/>Trivy fs"]
        SEC["Job Secrets<br/>Gitleaks"]
        IAC["Job IaC<br/>Trivy config (opt-in)"]
        CON["Job Container<br/>Trivy image (opt-in)"]
        GATE["Job Security Gate<br/>agrega por IDs de artifacts"]
    end
    PR --> CALL
    CALL --> SAST & SCA & SEC & IAC & CON
    SAST & SCA & SEC & IAC & CON -->|"relatório redigido<br/>artifact"| GATE
    GATE --> RES{{"Check obrigatório<br/>pass, fail ou incomplete"}}
    RES --> MERGE["Ruleset do GitHub<br/>libera ou bloqueia o merge"]
```

### 2. Sequência de uma execução

```mermaid
sequenceDiagram
    autonumber
    participant Dev as Desenvolvedor
    participant GH as GitHub Actions
    participant Job as Job de scanner
    participant Core as Core (checkout por SHA)
    participant Gate as Job Security Gate

    Dev->>GH: abre pull request
    GH->>Job: inicia job isolado (contents read)
    Job->>Core: checkout do core em diretório separado
    Job->>Job: checkout do consumidor sem credenciais persistidas
    Job->>Job: baixa o scanner e confere o SHA-256 oficial
    Job->>Job: snapshot limitado, sem symlinks, scanner sem shell
    Job->>GH: publica relatório redigido como artifact
    GH->>Gate: dispara depois dos produtores, mesmo em falha
    Gate->>GH: baixa somente os artifact-ids dos produtores
    Gate->>Gate: confere origem, versão, política e regras
    Gate->>GH: check Security Gate (pass, fail ou incomplete)
    GH-->>Dev: PR liberado ou bloqueado
```

### 3. Pipeline interno do core

O mesmo núcleo roda na CLI local e nos workflows. Cada etapa tem fronteira própria (módulos `config`, `execution`, `adapters`, `pipeline`, `policies`, `reporting`).

```mermaid
flowchart LR
    P["Política confiável<br/>carregada e validada"] --> S["Snapshot limitado<br/>sem symlinks, com tetos"]
    S --> T["Toolchain<br/>caminho absoluto + SHA-256"]
    T --> V["Versão do scanner<br/>conferida"]
    V --> X["Execução sem shell<br/>ambiente mínimo e timeout"]
    X --> A["Parsing em memória<br/>allowlist de campos"]
    A --> R["Redação e fingerprint<br/>deduplicação"]
    R --> G{"Gate puro<br/>determinístico"}
    G --> O["Publicação atômica<br/>JSON e Markdown"]
```

### 4. Decisão do Security Gate

```mermaid
flowchart TD
    START(["Relatório + política confiável"]) --> D1{"Digest da política<br/>igual ao do relatório?"}
    D1 -->|"não"| ERR["error<br/>policy_digest_mismatch"]
    D1 -->|"sim"| D2{"Relatório consistente?<br/>scanners únicos, contagens e fingerprints"}
    D2 -->|"não"| ERR2["error<br/>report_inconsistent"]
    D2 -->|"sim"| D3{"Todo scanner obrigatório<br/>ou solicitado concluiu?"}
    D3 -->|"não"| INC["incomplete<br/>exit 3"]
    D3 -->|"sim"| D4["Remove findings cobertos por<br/>exceção válida e não expirada"]
    D4 --> D5{"Algum limite por severidade<br/>excedido ou segredo detectado?"}
    D5 -->|"sim"| FAIL["fail<br/>exit 1"]
    D5 -->|"não"| PASS["pass<br/>exit 0"]
```

Exit codes: **0** aprovado · **1** política reprovada · **2** erro ou entrada inválida · **3** execução obrigatória incompleta. Scanner ausente, timeout, erro, relatório parcial ou saída importada **nunca** produzem aprovação.

### 5. Fronteiras de confiança

```mermaid
flowchart LR
    subgraph NC["Não confiável"]
        REPO["Código do consumidor"]
        PRIN["Entradas do PR"]
    end
    subgraph LIM["Barreiras do core"]
        SNAP["Snapshot somente leitura<br/>limites de tamanho e arquivos"]
        ENV["Processo sem shell<br/>HOME temporário, sem segredos"]
        PARSE["Parsing por allowlist<br/>redação por construção"]
    end
    subgraph CONF["Confiável e fixado"]
        POL["Política e regras do core"]
        BIN["Binários com SHA-256"]
        WF["Workflows e actions por SHA"]
    end
    REPO --> SNAP --> ENV --> PARSE
    POL --> ENV
    BIN --> ENV
    PRIN -.->|"nunca decide política"| POL
    WF --> ENV
```

O consumidor fornece **dados**, nunca comandos, flags, binários, políticas ou regras. Nada do consumidor é instalado, compilado ou executado.

### 6. Contrato do relatório (`security-report/v1`)

```mermaid
classDiagram
    class Report {
        schema_version 1.0.0
        report_id UUID
        generated_at UTC
        requested_scanners
    }
    class Source {
        provider github_actions ou local
        repository
        commit_sha
        run_id
    }
    class PolicyReference {
        id
        version
        digest sha256
    }
    class Scanner {
        id
        version
        required
        status
        findings_count
        binary_digest
        rules_digest
    }
    class Finding {
        fingerprint sha256
        category
        rule_id
        severity
        cwe
        cve
        location
        confidence
    }
    class Gate {
        status pass fail incomplete error
        reasons
        exceptions_applied
    }
    Report "1" --> "1" Source
    Report "1" --> "1" PolicyReference
    Report "1" --> "*" Scanner
    Report "1" --> "*" Finding
    Report "1" --> "1" Gate
```

Categorias: `sast`, `sca`, `secret`, `container`, `iac`, `dast`, `workflow`, `ai_eval`. Severidades: `critical`, `high`, `medium`, `low`, `info`, `unknown`. Status de scanner: `completed`, `failed`, `skipped`, `not_applicable`, `timeout`. Detalhes em [docs/report-contract.md](docs/report-contract.md).

### 7. Capacidades opcionais (M4)

Todas reutilizam o mesmo contrato ou produzem artefatos próprios, têm check independente e **não substituem** o Security Gate.

```mermaid
flowchart TD
    REP["security-report/v1"] --> SARIF["sarif<br/>SARIF 2.1.0"]
    SARIF -.->|"upload opcional<br/>feito pelo consumidor"| CS["GitHub Code Scanning"]
    REPO2["Repositório consumidor"] --> SBOM["sbom<br/>Syft, CycloneDX 1.6"]
    REPO2 --> K8S["kubernetes<br/>Conftest + Rego central"]
    K8S --> REP2["Relatório v1<br/>categoria iac"]
    subgraph LAB["Laboratórios locais do core (127.0.0.1)"]
        NUC["nuclei-lab"]
        ZAP["zap-lab<br/>baseline passivo"]
        AI["ai-eval-lab<br/>respondedor determinístico"]
    end
    LAB --> REP3["Relatório v1<br/>dast e ai_eval"]
```

Nos laboratórios, o próprio core sobe o alvo HTTP em `127.0.0.1` (modos `safe` e `vulnerable`), roda a ferramenta contra ele e confere que o tráfego observado é o esperado. Não existe parâmetro de URL, host ou credencial externa.

```mermaid
sequenceDiagram
    autonumber
    participant CLI as Comando do laboratório
    participant LAB as Alvo local 127.0.0.1
    participant TOOL as Ferramenta verificada
    participant REL as Relatório v1

    CLI->>LAB: sobe servidor safe ou vulnerable (porta efêmera)
    CLI->>TOOL: executa com hash conferido, ambiente mínimo e timeout
    TOOL->>LAB: requisições
    LAB-->>CLI: contagem de requisições observadas
    TOOL-->>CLI: saída bruta (somente em memória)
    CLI->>CLI: parser por allowlist, textos de catálogo central
    CLI->>REL: findings redigidos, ou incompleto se o tráfego não bater
```

### 8. Release e proveniência

A release só publica as distribuições que foram construídas de forma reproduzível, **atestadas** pelo GitHub/Sigstore e **verificadas** offline antes de qualquer escrita.

```mermaid
flowchart TD
    D(["Dispatch em main<br/>dry-run por padrão"]) --> B1["Build 1"]
    D --> B2["Build 2"]
    B1 & B2 --> EQ{"Bytes idênticos?"}
    EQ -->|"não"| X1["Falha: build não reproduzível"]
    EQ -->|"sim"| AT["Atestação SLSA Build Provenance<br/>workflow provenance.yml, OIDC"]
    AT --> VF["verify-release<br/>SHA256SUMS + atestação + commit + workflow"]
    VF -->|"falhou"| X2["Nada é publicado"]
    VF -->|"ok"| DR{"dry-run?"}
    DR -->|"sim"| END1["Encerra sem tag nem release"]
    DR -->|"não"| PUB["Tag + release imutável<br/>wheel, sdist e SHA256SUMS"]
```

Para o consumidor verificar uma release:

```bash
gh release download v0.2.0 --repo Cosmess/secforge-pipelines --dir dist
security-pipeline verify-release --dist dist --repo Cosmess/secforge-pipelines --gh "$(command -v gh)"
```

A v0.1.0 é imutável e foi publicada antes da atestação; ela não possui proveniência assinada. Veja [docs/provenance.md](docs/provenance.md).

## Instalação

### Pacote de release

```bash
# 1. baixe os assets da release e confira a integridade antes de instalar
gh release download v0.2.0 --repo Cosmess/secforge-pipelines --dir dist
(cd dist && shasum -a 256 -c SHA256SUMS)

# 2. instale em um ambiente virtual com Python 3.12
python3.12 -m venv .venv
.venv/bin/pip install dist/secforge_pipelines-0.2.0-py3-none-any.whl
.venv/bin/security-pipeline --help
```

### A partir do código-fonte

Requisitos: Git, uv 0.9.17 e Python 3.12.12 (provisionado por uv).

```bash
git clone https://github.com/Cosmess/secforge-pipelines.git && cd secforge-pipelines
python3 -m venv .tools && .tools/bin/python -m pip install uv==0.9.17
.tools/bin/uv sync --frozen
.tools/bin/uv run --frozen security-pipeline validate-policy --policy policies/default.yml
.tools/bin/uv run --frozen security-pipeline validate-report --input tests/fixtures/report.v1.json
```

Validação estrutural retorna 0 sem atestar execução nem aprovar segurança.

### Scanners

Os binários **não** são distribuídos nem baixados pela CLI. Instale as versões fixadas, confira o SHA-256 contra o manifesto oficial da mesma release e monte um manifesto de toolchain em local confiável, fora do repositório consumidor (veja [docs/configuration.md](docs/configuration.md) e [docs/scanner-integrity.json](docs/scanner-integrity.json)):

```bash
.tools/bin/uv venv .tools/semgrep --python 3.12.12
.tools/bin/uv pip sync --python .tools/semgrep/bin/python --require-hashes tools/semgrep-requirements.lock
# Trivy 0.77.0 e Gitleaks 8.30.0: baixe das releases oficiais e confira o SHA-256
```

No GitHub Actions o core instala os scanners sozinho, por URLs fixas e hashes de [tools/](tools/).

## Uso rápido

### No GitHub Actions

Copie [examples/github-consumer/security.yml](examples/github-consumer/security.yml) para `.github/workflows/security.yml` e **mantenha o SHA completo** do core (atualize por PR revisado):

```yaml
name: Segurança
on:
  pull_request:
    branches: [main]
permissions:
  contents: read
jobs:
  security:
    uses: Cosmess/secforge-pipelines/.github/workflows/security-pipeline.yml@<SHA-COMPLETO-REVISADO>
    with:
      language: auto          # auto, python, nodejs, java ou dotnet
      iac_scanning: false     # true torna IaC obrigatório
      container_scanning: false
      artifact-prefix: security
```

Configure um ruleset exigindo o check **Security Gate**. Nunca herde secrets nem use `pull_request_target` com código do PR. Guia completo: [docs/github-integration.md](docs/github-integration.md).

As capacidades opcionais são workflows reutilizáveis independentes, no mesmo estilo:

| Workflow | Check | Entradas principais |
|---|---|---|
| `sbom.yml` | SBOM | `repo-path`, `artifact-prefix` |
| `kubernetes.yml` | Kubernetes Policy | `repo-path`, `artifact-prefix` |
| `nuclei-lab.yml` | Nuclei Lab | `mode` (safe/vulnerable) |
| `zap-lab.yml` | ZAP Lab | `mode` |
| `ai-eval-lab.yml` | AI Eval Lab | `mode` |
| `provenance.yml` | Atestar proveniência | manual, somente em `main` |

### Na linha de comando

```bash
security-pipeline scan   --repo /caminho/consumidor --toolchain /caminho/confiavel/toolchain.json --output /caminho/relatorios
security-pipeline gate   --report /caminho/relatorios/report.json --policy policies/default.yml --output /caminho/relatorios/gated.json
security-pipeline report --input  /caminho/relatorios/gated.json --format markdown --output /caminho/relatorios/resumo.md
security-pipeline sarif  --input  /caminho/relatorios/report.json --output /caminho/relatorios/report.sarif
```

O diretório de saída deve ficar **fora** do consumidor. `scan` publica `report.json` e `report.md` mesmo quando um scanner falha.

## Referência da CLI

| Comando | Para que serve | Observação |
|---|---|---|
| `validate-report` / `validate-policy` | Valida contrato estruturalmente | Não atesta execução |
| `scan` | Executa os scanners em um snapshot e aplica o gate | `--iac`, `--container-image` opcionais |
| `gate` | Reavalia um relatório com política confiável do operador | Não autentica artifacts de terceiros |
| `report` | Exporta resumo Markdown | — |
| `normalize` | Importa saídas existentes de scanners | Sempre `incomplete` (não prova execução) |
| `sarif` | Exporta SARIF 2.1.0 | Sem resultados não significa aprovação |
| `sbom` | Gera inventário CycloneDX 1.6 | Código 3 quando não há pacotes suportados |
| `kubernetes` | Avalia manifests com Rego central | Sem manifests: não aplicável, nunca pass |
| `nuclei-lab` | Nuclei contra o laboratório do core | Sem alvos externos |
| `zap-lab` | ZAP passivo contra o laboratório do core | Requer Java 17 ou 21 |
| `ai-eval-lab` | Harness de IA contra respondedor próprio | Não é um modelo |
| `verify-release` | Confere SHA256SUMS e atestação | Falha retorna 1 (`unverified`) |

## Política, gate e exceções

A política padrão ([policies/default.yml](policies/default.yml)) exige SAST, SCA e secrets e bloqueia `critical` e `high`. Limites e exceções:

```yaml
schema_version: '1.0.0'
id: default
version: '1.0.0'
required_scanners: [semgrep, sca, gitleaks]
thresholds: {critical: 0, high: 0, medium: 10, unknown: 0}
secrets: {block_on_detection: true}
execution: {fail_on_required_scanner_error: true}
exceptions: []   # cada exceção exige fingerprint, justificativa, dono, aprovador, ticket e expiração
```

- Uma exceção só vale para **um fingerprint exato**, para **aquela política** e **até expirar**.
- A política efetiva precisa ser confiável: nunca a do PR. O relatório carrega o digest da política usada e o gate recusa divergência.
- Capacidades opcionais habilitadas (IaC, container) passam a ser obrigatórias; não é possível rebaixá-las alterando o relatório.

## Modelo de segurança

- **Fail-closed**: erro, timeout, saída malformada ou parcial resulta em `incomplete` ou `error`, nunca em sucesso.
- **Sem execução do consumidor**: nenhum build, restore, script ou dependência dele roda; sem Docker socket; imagens nunca são executadas.
- **Supply chain**: binários por URL fixa e SHA-256; actions por SHA completo; `uv.lock` com hashes; core em checkout separado e fixado.
- **Privilégio mínimo**: jobs com `contents: read`; só o job de proveniência recebe `id-token`/`attestations: write` e só o publicador recebe `contents: write`.
- **Redação por construção**: findings publicam campos de uma allowlist; valores de segredos, requests, responses e paths da máquina não são persistidos.
- **Releases imutáveis**: sem tags móveis; tags e assets nunca são sobrescritos.
- Modelo de ameaças e decisões: [docs/threat-model.md](docs/threat-model.md) e [ADRs](docs/adr/). Reporte vulnerabilidades conforme [SECURITY.md](SECURITY.md).

## Limitações

- As regras SAST são um padrão **mínimo** de execução dinâmica/de processo, não cobertura OWASP. Gitleaks examina o diretório, sem histórico Git. Cobertura IaC demonstrada: Dockerfile.
- Container exige digest e os namespaces `docker.io/library/` e `ghcr.io/cosmess/`; a imagem de teste tem vulnerabilidades conhecidas e não é recomendação de uso.
- **DAST (Nuclei e ZAP) e AI Evals rodam apenas em laboratórios do próprio core.** Não medem aplicações reais nem modelos reais; o ASR do controle de IA vale só para o respondedor de laboratório. Alvos reais exigem ADR próprio, autorização e allowlist.
- O **exportador para o projeto 02** não foi implementado: o contrato de ingestão e autenticação não existe ([ADR 0015](docs/adr/0015-exportador-condicionado.md)).
- Proveniência corresponde a **SLSA Build L2**, não L3. A v0.1.0 não tem atestação.
- Kubernetes não renderiza Helm/Kustomize e não cobre RBAC, NetworkPolicy nem admission. O SBOM é inventário de componentes, sem grafo transitivo completo.
- Medições (falsos positivos/negativos, latência) vêm de uma amostra pequena de laboratório e **não** estimam taxas em código real: [docs/measurements.md](docs/measurements.md).

## Qualidade, evidências e documentação

```bash
.tools/bin/uv run --frozen ruff check . && .tools/bin/uv run --frozen ruff format --check .
.tools/bin/uv run --frozen mypy
.tools/bin/uv run --frozen pytest
.tools/bin/uv run --frozen python scripts/export_schemas.py && git diff --exit-code -- schemas/
.tools/bin/uv run --frozen zizmor --offline .github/workflows/
.tools/bin/actionlint -shellcheck= .github/workflows/*.yml
```

Cada capacidade foi entregue em PR próprio, com ADR, testes, controle seguro e controle negativo executados de verdade no GitHub e relatórios reais versionados em [docs/evidence/](docs/evidence/).

| Tema | Documentos |
|---|---|
| Começar | [Quickstart](docs/getting-started.md), [integração GitHub](docs/github-integration.md), [configuração](docs/configuration.md), [troubleshooting](docs/troubleshooting.md) |
| Arquitetura e contrato | [Arquitetura](docs/architecture.md), [contrato v1](docs/report-contract.md), [cobertura dos scanners](docs/scanner-support.md), [ADRs](docs/adr/) |
| Capacidades M4 | [SBOM](docs/sbom.md), [SARIF](docs/sarif.md), [Kubernetes](docs/kubernetes.md), [Nuclei](docs/nuclei.md), [ZAP](docs/zap.md), [AI evals](docs/ai-eval.md), [proveniência](docs/provenance.md), [medições](docs/measurements.md) |
| Projeto | [Progresso](docs/progress.md), [plano](docs/implementation-plan.md), [ameaças](docs/threat-model.md), [licenças](docs/licenses.md), [changelog](CHANGELOG.md), [especificação](codex.md), [instruções](AGENTS.md), [contribuição](CONTRIBUTING.md) |

## Roadmap e estado dos milestones

```mermaid
flowchart LR
    M0["M0 Fundação<br/>contratos e CLI"] --> M1["M1 Motor<br/>Semgrep, SCA, Gitleaks"]
    M1 --> M2["M2 Workflows<br/>reutilizáveis e demos"]
    M2 --> M3["M3 Container e IaC<br/>release v0.1.0"]
    M3 --> M4["M4 Pós-MVP<br/>release v0.2.0"]
    M4 -.-> F["Futuro<br/>exportador, modelo real de IA"]
```

| Milestone | Entrega | Estado |
|---|---|---|
| M0 | Contratos v1, schemas, CLI de validação, CI de qualidade | Concluído |
| M1 | Runner seguro, adaptadores, normalização, política e exceções | Concluído |
| M2 | Workflows reutilizáveis, agregação por IDs, exemplos em 4 linguagens | Concluído |
| M3 | Trivy image/config, documentação, release v0.1.0 imutável | Concluído |
| M4 | SBOM, SARIF, Nuclei, ZAP, Kubernetes, AI evals (controle), proveniência, medições, release v0.2.0 | Concluído, exceto itens condicionados abaixo |
| Futuro | Exportador ao projeto 02 (precisa de contrato); avaliação de modelo real de IA (precisa de alvo autorizado e orçamento) | Não iniciado, por restrição do plano |

## Licença

Apache-2.0. Veja [LICENSE](LICENSE) e a [revisão de licenças](docs/licenses.md). As ferramentas externas (Semgrep, Trivy, Gitleaks, Syft, Nuclei, Conftest, ZAP) mantêm suas próprias licenças e não são redistribuídas neste pacote.
