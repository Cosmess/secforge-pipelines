# CODEX — Projeto 01 | DevSecOps Security Pipeline Platform

> Especificação de produto e guia de implementação para o Codex. Versão 1.0 · Proposta inicial · 14/12/2026.
> Nome técnico sugerido: `devsecops-security-pipelines`. Este documento não descreve uma implementação existente.

## 1. Missão e contexto

Construir uma biblioteca open source de segurança como código (Security as Code) que permita a times de engenharia integrar scanners, políticas e verificações de segurança em repositórios GitHub com pouca configuração. O sistema deve orquestrar ferramentas existentes, não reinventar scanners.

O projeto é a primeira etapa de um ecossistema AppSec, DevSecOps e AI Security. Seu contrato de relatórios será consumido futuramente pelo projeto 02 (`devsecops-security-platform`). Deve funcionar de forma independente, sem SaaS, banco de dados, credenciais AWS ou serviço externo obrigatório.

**Público-alvo:** engenheiros backend, equipes AppSec/DevSecOps, Platform Engineering, software houses e fintechs com múltiplos repositórios .NET, Java, Node.js e Python.

**Objetivos:** padronizar controles; reduzir configuração duplicada; impedir regressões relevantes por políticas auditáveis; gerar evidências de execução; permitir expansão por adaptadores; demonstrar competências de segurança e engenharia de plataforma.

**Não objetivos do MVP:** dashboard web, autenticação multi-tenant, exploração autônoma, correção automática de código, scanner próprio, gestão centralizada de incidentes, instalação em nuvem, cobertura total de OWASP, ou certificação de conformidade. Não prometer ausência de vulnerabilidades.

## 2. Decisões arquiteturais

| Tema | Decisão inicial | Evolução |
|---|---|---|
| Orquestração | GitHub Actions reusable workflows (`workflow_call`) | Outros provedores via CLI |
| Core | Python 3.12+; escolher versão suportada e fixá-la | Distribuição PyPI após validação |
| CLI | Typer ou argparse (escolher um); Pydantic para modelos | Plugins documentados |
| Testes | pytest, fixtures sintéticas, testes de contrato | Integração end-to-end em GitHub |
| Lint e tipos | Ruff, mypy, actionlint, zizmor | Regras de segurança próprias |
| Configuração | YAML validado por schema, política versionada | OPA/Rego opcional, sem dois motores concorrentes |
| Relatórios | JSON canônico v1, SARIF quando aplicável, Markdown | Exportação ao projeto 02 |
| Distribuição | Reusable workflows e pacote CLI versionado | Imagem OCI assinada |
| Infra | GitHub-hosted runners, sem AWS obrigatória | ECR/EKS, OIDC e deploy seguro em exemplos opcionais |

Priorizar baixo acoplamento, SOLID onde útil, tipagem explícita, funções puras no motor de políticas, erros estruturados e interfaces de adaptação pequenas. Não introduzir microsserviços, Redis ou filas nesta etapa.

## 3. Arquitetura de referência

```mermaid
flowchart TD
    A[Repositório consumidor: PR/push] --> B[Workflow central fixado por SHA]
    B --> C[Preflight e seleção de scanners]
    C --> D[SAST / SCA / Secrets / Container / IaC]
    D --> E[Adaptadores e normalização]
    E --> F[Relatório JSON canônico]
    F --> G[Security Gate determinístico]
    G --> H[Check obrigatório no GitHub]
    F --> I[Artifacts e resumo Markdown]
    I -. integração futura .-> J[Projeto 02]
```

Separar checkout do repositório consumidor (código não confiável) dos arquivos de políticas, scripts e regras centrais (release confiável e fixada). Um reusable workflow não faz checkout automático do seu próprio repositório; `actions/checkout` normalmente recupera o repositório chamador. Implementar bootstrap explícito do core por pacote/artefato com versão e integridade verificadas ou segundo checkout fixado e permitido. Não executar scripts de segurança vindos do PR para tomar decisões de política.

## 4. Escopo funcional e ferramentas

| ID | Capacidade | Ferramenta inicial | Prioridade |
|---|---|---|---|
| F01 | SAST multilinguagem | Semgrep com regras revisadas e versionadas | MVP |
| F02 | SCA de manifests/lockfiles | Trivy filesystem ou OSV-Scanner (um no MVP) | MVP |
| F03 | Secret scanning | Gitleaks com saída redigida | MVP |
| F04 | Container scanning | Trivy image (imagem local/digest confiável) | MVP após F01–03 |
| F05 | IaC scanning | Checkov ou Trivy config (um inicialmente) | MVP após F01–03 |
| F06 | Normalização e deduplicação | Core Python | MVP |
| F07 | Security gate e políticas | Core Python | MVP |
| F08 | Resumos e artifacts | GitHub job summary + JSON/Markdown | MVP |
| F09 | SBOM | Syft / CycloneDX ou SPDX | v0.2 |
| F10 | DAST baseline | OWASP ZAP em aplicação de laboratório autorizada | v0.2 |
| F11 | Segurança de workflows | actionlint + zizmor | MVP (self-check) |
| F12 | CodeQL / SARIF upload | Integração opcional conforme licença/permissão | v0.2 |
| F13 | Assinatura/proveniência | Cosign, attestations, SLSA | v0.3 |
| F14 | Kubernetes policies | Conftest/OPA ou Kyverno CLI | v0.3 |
| F15 | AI Security Evals | Promptfoo em app de teste autorizado | v0.3 |
| F16 | Exportador de relatórios | Adaptador HTTP opcional para projeto 02 | v0.4 |

Validar versões, licenças, flags e compatibilidade de saída diretamente na documentação oficial durante implementação. Não depender de recursos pagos para o caminho padrão. Scanners podem ter cobertura diferente por linguagem; documentar limitações, não declarar cobertura plena. A execução deve registrar quando uma capacidade não é aplicável, em vez de produzir um falso sucesso.

## 5. Estrutura sugerida do repositório

```text
devsecops-security-pipelines/
├── AGENTS.md                  # instruções curtas de trabalho do Codex
├── codex.md                   # esta especificação
├── README.md
├── LICENSE                    # escolher após revisar dependências; Apache-2.0 é proposta
├── SECURITY.md
├── CONTRIBUTING.md
├── CHANGELOG.md
├── pyproject.toml
├── .github/
│   ├── workflows/
│   │   ├── ci.yml
│   │   ├── security-pipeline.yml
│   │   ├── sast.yml
│   │   ├── sca.yml
│   │   ├── secrets.yml
│   │   ├── container.yml
│   │   ├── iac.yml
│   │   ├── security-gate.yml
│   │   └── release.yml
│   └── CODEOWNERS
├── src/security_pipeline/
│   ├── cli.py
│   ├── config.py
│   ├── models.py
│   ├── adapters/              # semgrep, trivy, gitleaks etc.
│   ├── normalization/         # fingerprints, severity, sanitation
│   ├── policies/              # loader, evaluator, exceptions
│   ├── reporting/             # json, markdown, sarif opcional
│   └── execution/             # scanner runner, timeouts, exit mapping
├── schemas/
│   ├── report.v1.schema.json
│   └── policy.v1.schema.json
├── policies/
│   ├── default.yml
│   ├── fintech.yml
│   └── ai-security.yml
├── rules/                     # regras fixadas e revisadas
├── examples/
│   ├── dotnet-api/
│   ├── nodejs-api/
│   ├── python-api/
│   ├── java-api/
│   └── github-consumer/
├── tests/
│   ├── unit/
│   ├── contract/
│   ├── integration/
│   └── fixtures/
└── docs/
    ├── architecture.md
    ├── threat-model.md
    ├── configuration.md
    ├── report-contract.md
    ├── scanner-support.md
    ├── getting-started.md
    ├── troubleshooting.md
    └── adr/
```

O Codex pode ajustar a árvore por ADR, mas manter fronteiras entre scanners, normalização, políticas e publicação. Criar somente o necessário para cada milestone. Diretórios vazios ou stubs não contam como funcionalidade entregue.

## 6. Experiência de uso e contrato de configuração

Exemplo conceitual no repositório consumidor. Substituir placeholders por valores reais verificados na implementação. Os inputs são um contrato proposto, não opções nativas de GitHub.

```yaml
name: Security Pipeline
on:
  pull_request:
    branches: [main, develop]
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  security:
    uses: OWNER/devsecops-security-pipelines/.github/workflows/security-pipeline.yml@FULL_REVIEWED_COMMIT_SHA
    with:
      language: auto
      profile: default
      sast: true
      sca: true
      secret_scanning: true
      container_scanning: false
      iac_scanning: false
```

Inputs previstos: `language` (`auto`, `dotnet`, `nodejs`, `python`, `java`), `profile` (allowlist), flags booleanas e limites controlados. Defaults: SAST/SCA/secrets ativados; container/IaC habilitados explicitamente ou mediante detecção e política. Nenhum input deve ser interpretado como shell. Validar caminhos contra raiz permitida, rejeitar traversal, valores arbitrários de comandos e opções não suportadas. Não oferecer `secrets: inherit` como padrão.

A política central deve definir scanners obrigatórios; um consumidor não pode desativá-los e receber PASS. Configuração solicitada e política efetiva precisam aparecer no relatório. Para controles organizacionais, usar rulesets/checks obrigatórios administrados e proteger alterações aos workflows; o YAML sozinho não impede que um mantenedor remova o controle.

### CLI (interface a implementar)

```bash
security-pipeline validate-policy --policy policies/default.yml
security-pipeline scan --repo . --profile default --output reports/
security-pipeline normalize --input reports/raw/ --output reports/report.json
security-pipeline gate --report reports/report.json --policy policies/default.yml
security-pipeline report --input reports/report.json --format markdown
```

Definir exit codes estáveis: 0 = sucesso, 1 = política reprovada, 2 = erro operacional/entrada inválida; 3 = execução incompleta obrigatória. Documentar saída estruturada. O código de saída de cada scanner tem semântica própria: diferenciar findings de falha de execução. Nunca mascarar erro com `|| true` sem tratamento explícito.

## 7. Contrato canônico de relatórios — `security-report/v1`

Contrato compartilhado com o projeto 02. Implementar JSON Schema e fixtures versionadas. Mudanças incompatíveis exigem nova versão e documentação de migração. `report_id` UUID gerado por execução; timestamps UTC ISO-8601; identificadores de execução GitHub como strings; severidade em minúsculas. O ambiente local pode usar source provider `local` e IDs nulos. O backend futuro deve autenticar a origem, não confiar nestes campos por si só.

```json
{
  "schema_version": "1.0.0",
  "report_id": "b5837d35-c00f-4de3-a53e-9819df0fa028",
  "generated_at": "2026-12-14T18:00:00Z",
  "source": {
    "provider": "github_actions",
    "repository_id": "123456789",
    "repository": "example/payments-api",
    "commit_sha": "0123456789abcdef0123456789abcdef01234567",
    "ref": "refs/heads/main",
    "run_id": "100001",
    "run_attempt": 1
  },
  "policy": {"id": "default", "version": "1.0.0", "digest": "sha256:EXAMPLE"},
  "scanners": [
    {"id": "semgrep", "version": "EXAMPLE", "required": true, "status": "completed", "duration_ms": 3200, "findings_count": 1}
  ],
  "findings": [
    {"fingerprint": "sha256:EXAMPLE", "scanner_id": "semgrep", "category": "sast", "rule_id": "example-rule", "title": "Example finding", "severity": "high", "cwe": ["CWE-89"], "cve": [], "location": {"path": "src/example.py", "line": 12}, "remediation": "Use parameterized queries", "confidence": "medium"}
  ],
  "gate": {"status": "fail", "reasons": ["high threshold exceeded"], "exceptions_applied": []}
}
```

Exemplo ilustrativo: os digests, versões e rule IDs marcados EXAMPLE não satisfazem o schema definitivo. Testes devem usar valores válidos. Campos opcionais: package name/version/ecosystem, image digest, evidence reference redigida, scanner metadata allowlisted, CVSS e vector quando fornecidos. Categorias `sast`, `sca`, `secret`, `container`, `iac`, `dast`, `workflow`, `ai_eval`. Severidades `critical`, `high`, `medium`, `low`, `info`, `unknown`. Status scanner `completed`, `failed`, `skipped`, `not_applicable`, `timeout`; status gate `pass`, `fail`, `incomplete`, `error`.

Fingerprints determinísticos por scanner, regra e localização semântica (não depender só do número da linha); para SCA incluir pacote/versão/advisory e escopo; para segredo não armazenar valor nem hash simples do segredo. Deduplicar apenas ocorrências com identidade compatível; preservar associação com ferramentas distintas. Registrar versão da estratégia de fingerprint. Não forçar mapeamento CVSS quando a ferramenta não fornece dados.

## 8. Security Quality Gate e exceções

```yaml
schema_version: '1.0.0'
id: default
version: '1.0.0'
required_scanners: [semgrep, sca, gitleaks]
thresholds:
  critical: 0
  high: 0
  medium: 10
  unknown: 0
secrets:
  block_on_detection: true
execution:
  fail_on_required_scanner_error: true
exceptions: []
```

`sca` é ID lógico do scanner selecionado (registrar engine concreto em metadata). Limites representam máximos tolerados após deduplicação e exceções válidas; política default avalia todos os findings ativos no relatório. Segredos confirmados pelo scanner seguem regra própria e não são ignorados por limiar geral. Política `fintech` pode ser mais restritiva. Não inferir explotabilidade a partir apenas da severidade.

Fluxo: validar schema e política; confirmar scanners obrigatórios concluídos ou não aplicabilidade autorizada e justificável; normalizar; aplicar exceções aprovadas; avaliar limiares; publicar razões e status. Falta de relatório obrigatório, timeout, parser inválido, falha de download ou scanner ausente = `incomplete`/`error` e check não aprovado. Publicar relatório mesmo em falha, sem converter a execução final em sucesso. Não usar LLM para aprovar ou bloquear.

Exceções devem conter ID, fingerprint/escopo preciso, justificativa, responsável, aprovação por revisão confiável, data de expiração, ticket e política associada. Proibir exceções coringa sem processo administrativo explícito. Expiradas voltam a bloquear. Alteração em PR não confiável não deve ser suficiente para liberar uma falha. Documentar modo baseline como evolução: baseline protegido, comparação por fingerprint, distinção entre novos e existentes, sem apagar histórico. Testar cenários de baseline fraudado.

## 9. Threat modeling e requisitos de segurança

Criar `docs/threat-model.md` com ativos, atores, DFD, trust boundaries, STRIDE, abuso, riscos e controles verificáveis. Ativos: código, tokens, regras, artifacts, resultados, disponibilidade do CI e reputação do projeto.

| Risco | Controle obrigatório |
|---|---|
| Código malicioso em PR/fork | Runner efêmero; sem segredos/deploy; não executar código de PR em contexto privilegiado |
| `pull_request_target` e confused deputy | Não usar para checkout/execução de código não confiável; nenhum workflow privilegiado baseado só em artifacts de PR |
| Supply chain de Actions/scanners | Fixar ações e workflows externos por SHA revisado; verificar downloads e digests; atualizar por PR auditado |
| Script injection | Inputs tipados, argumentos separados, subprocess sem shell, sem interpolar título de PR/branch em script |
| Token excessivo | `permissions: contents: read` como padrão; permissões extras somente em jobs isolados e justificados |
| Política adulterada | Política central confiável e versionada; CODEOWNERS/rulesets; digest registrado |
| Secrets nos relatórios | Redação antes de persistir/publicar; não incluir snippets/tokens; outputs e logs minimizados |
| Cache/artifact poisoning | Escopos de confiança separados; validar schema, origem e tamanho; não executar artifacts |
| Evasão por falha de scanner | Gate fail-closed para controles obrigatórios; status explícito de execução incompleta |
| SSRF e DAST fora de escopo | Targets allowlisted, ambiente próprio, rate limit, timeout; bloquear endereços internos não autorizados e redirects fora de escopo |
| Abuso de recursos | Limites de CPU/memória quando disponíveis, timeout, tamanho/quantidade de arquivos, concorrência |

Scanners, dependências, Dockerfiles e regras são potencialmente hostis. Evitar instalação/execução de dependências e build de Docker de PR quando a análise estática for suficiente; build opcional em runner isolado sem credenciais. Não montar Docker socket em workloads não confiáveis. Evitar self-hosted runners persistentes para PRs não confiáveis. Se houver deploy futuro na AWS, usar OIDC com condições de subject/audience e IAM mínimo, separado dos scans.

DAST: começar com baseline passivo em serviço de teste dedicado e autorizado, sem apontar para produção/terceiros. AI Evals: dados sintéticos, endpoints autorizados, ferramentas simuladas e orçamento limitado; não enviar código, findings brutos ou credenciais a modelos externos. Não incorporar exploração autônoma.

## 10. Requisitos não funcionais e testes

- Reprodutibilidade: versões e hashes registrados; fixtures e lockfiles; sem dependências de versão `latest` no CI.
- Compatibilidade: exemplos mínimos para .NET, Java, Node.js e Python; documentar quais scanners realmente cobrem cada linguagem/ecossistema.
- Privacidade: caminhos relativos, sem dados pessoais desnecessários; artifacts redigidos; retenção configurável (proposta 7–14 dias), acesso conforme repositório.
- Desempenho: meta inicial de até 10 min para SAST/SCA/secrets em repositórios pequenos de referência, medir P50/P95 e tamanho; timeouts explícitos, sem garantia universal.
- Observabilidade: logs estruturados com scanner, duração, status e correlation ID; sem conteúdo sensível.
- Qualidade: cobertura de testes do core (meta >= 85%, foco em branches do gate), sem usar cobertura como único indicador.
- Testes unitários: parsing, severidade, fingerprint, exceções expiradas, thresholds, configurações inválidas, redação, exit codes.
- Testes de contrato: fixtures de cada scanner, JSON Schema, compatibilidade de v1, relatórios incompletos e desconhecidos.
- Integração: cada workflow executa contra app sintética conhecida; controle positivo e negativo; ausência de findings não equivale a prova de segurança.
- Adversariais defensivos: PR sem segredos, input malicioso, paths fora da raiz, JSON gigante, scanner timeout, relatório truncado, tentativa de sobrescrever política. Usar somente fixtures/ambientes próprios.

## 11. Roadmap e critérios de aceite

### M0 — Fundação (primeira tarefa)
- [ ] Criar estrutura inicial, README, AGENTS.md curto referenciando este codex.md, SECURITY.md e ADRs sobre stack e trust boundaries.
- [ ] Definir pyproject, dependências fixadas, CLI inicial e CI de lint/testes.
- [ ] Implementar modelos e schemas v1 com fixture válida; testes de validação.
- [ ] Documentar como executar localmente e no GitHub.

**Aceite:** clone limpo instala dependências, CLI `--help` funciona, testes passam, schema/fixture são válidos. Não incluir scanner fictício que retorne sucesso.

### M1 — Motor de segurança (Semgrep, SCA, Gitleaks)
- [ ] Implementar adaptadores a partir de fixtures reais sanitizadas; runner seguro com timeout e mapping de exit codes.
- [ ] Normalizar, deduplicar, redigir resultados; gerar Markdown e JSON.
- [ ] Implementar política default, gate determinístico e exceções expiradas.

**Aceite:** finding high em fixture reprova; relatório limpo e completo aprova; falha de scanner obrigatório não aprova; valores de segredos nunca aparecem em outputs/artifacts. CLI executável end-to-end.

### M2 — Reusable workflows e exemplos
- [ ] Implementar `.github/workflows/security-pipeline.yml` e jobs por scanner.
- [ ] Bootstrap confiável; artifacts por job; agregação segura; check final com nome estável.
- [ ] Executar em quatro exemplos de linguagem e documentar branch protection.
- [ ] Executar actionlint e zizmor no próprio projeto.

**Aceite:** PR de demo seguro passa; PR de demo com falha conhecida reprova; workflow funciona sem credenciais de nuvem; logs e relatórios são redigidos; falhas e cancelamentos não são tratados como PASS. Registrar evidências reais de CI antes de declarar concluído.

### M3 — Container/IaC e release v0.1
- [ ] Integrar Trivy image e IaC (Checkov ou Trivy config) com casos controlados.
- [ ] Implementar README com quickstart, tabela de cobertura, configuração, política e troubleshooting.
- [ ] Preparar versionamento SemVer, changelog, revisão de licenças, release imutável.

**Aceite:** release versionada, documentação reproduzível, dependências e referências revisadas, threat model atualizado. Este é o MVP utilizável.

### M4 — v0.2/v0.3 (pós-MVP)
- [ ] SBOM, SARIF opcional, DAST baseline, signing/provenance, OPA/Kubernetes e AI Security Evals, uma funcionalidade por PR.
- [ ] Medir ASR em testes de IA, falso positivo, falsos negativos em fixtures e custo/latência quando aplicável.
- [ ] Integrar exportador ao projeto 02 apenas após contrato de ingestão e autenticação definidos; não tornar obrigatório.

Estimativa de estudo/desenvolvimento: M0–M3 em 4–6 semanas a 10h/semana, sujeita a complexidade e integração real. Não é compromisso de prazo. Priorizar qualidade e evidências.

## 12. Instruções de trabalho para o Codex

1. Ler este documento e instruções `AGENTS.md` existentes; inspecionar o repositório e o estado do Git antes de modificar arquivos. Não sobrescrever trabalho do usuário.
2. Implementar apenas o milestone solicitado. Criar/atualizar `docs/progress.md` com decisões, entregas, testes executados, pendências e próximos passos. Usar ADR para alterar decisões estruturais.
3. Antes de adotar biblioteca, scanner ou Action, verificar documentação oficial, licença, versão e referência imutável. Não inventar SHAs, flags, APIs, resultados ou cobertura.
4. Código, identificadores e commits em inglês; documentação principal e comunicação em português. Usar Conventional Commits como proposta; não fazer commit/push sem solicitação.
5. Não acessar alvos não autorizados, não enviar dados sensíveis a terceiros, não solicitar credenciais reais em código, não alterar ambiente de produção. Sem `curl | sh` ou execução de conteúdo não verificado. Nunca executar comandos destrutivos sem aprovação explícita.
6. Trabalhar incrementalmente, com testes e diffs pequenos. Rodar lint, tipagem, testes e validação de workflows aplicáveis. Caso não seja possível rodar GitHub Actions remotamente, declarar isso; não simular sucesso.
7. Entregar resumo do que mudou, arquivos, comandos e resultados reais, riscos remanescentes e próximos passos. Não marcar checklist concluído se critérios de aceite não foram atendidos.

### Prompt inicial sugerido

> Leia o `codex.md` na raiz e inspecione o repositório. Implemente exclusivamente o M0 (fundação). Crie o `AGENTS.md` resumido, schemas e fixtures, CLI inicial e CI de qualidade. Registre ADRs, rode os testes disponíveis e apresente o resultado real. Não avance para scanners nem crie infraestrutura externa ainda.

## 13. Referências oficiais

- Codex / AGENTS.md: https://learn.chatgpt.com/docs/agent-configuration/agents-md
- GitHub reusable workflows: https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows
- GitHub Actions secure use: https://docs.github.com/en/actions/reference/security/secure-use
- OWASP DevSecOps Guideline: https://owasp.github.io/DevSecOpsGuideline/
- OWASP ASVS: https://asvs.owasp.org/
- Semgrep: https://semgrep.dev/docs/
- Trivy: https://trivy.dev/
- Gitleaks: https://github.com/gitleaks/gitleaks
- OSV-Scanner: https://google.github.io/osv-scanner/
- OWASP ZAP: https://www.zaproxy.org/docs/
- SLSA: https://slsa.dev/
- Sigstore: https://docs.sigstore.dev/
- Promptfoo: https://www.promptfoo.dev/docs/red-team/
