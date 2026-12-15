# SecForge Pipelines

Biblioteca open source de segurança como código. **MVP v0.1.0 — M0 a M3**: contratos v1, CLI local, Semgrep/SCA/Gitleaks,
Trivy image/config opt-in, gate determinístico e workflows reutilizáveis com bootstrap
confiável e agregação por IDs de artifacts.
Licença Apache-2.0 preservada.

Comece pelo [quickstart](docs/getting-started.md). Consulte a [cobertura e limitações](docs/scanner-support.md), [configuração/política](docs/configuration.md), [troubleshooting](docs/troubleshooting.md) e [revisão de licenças](docs/licenses.md). A distribuição está na [release v0.1.0](https://github.com/Cosmess/secforge-pipelines/releases/tag/v0.1.0).

## Instalar e verificar o core

Requisitos: Git, uv 0.9.17 e Python 3.12.12 (provisionado por uv se necessário).
O runner M1 suporta Linux/macOS; Windows nativo ainda não é suportado.

```bash
git clone https://github.com/Cosmess/secforge-pipelines.git
cd secforge-pipelines
python3 -m venv .tools
.tools/bin/python -m pip install uv==0.9.17
.tools/bin/uv sync --frozen
.tools/bin/uv run --frozen security-pipeline --help
.tools/bin/uv run --frozen security-pipeline validate-policy --policy policies/default.yml
.tools/bin/uv run --frozen security-pipeline validate-report --input tests/fixtures/report.v1.json
```

Validação estrutural retorna 0 sem atestar execução ou aprovar segurança.

## Preparar os scanners

Instale Semgrep CE **1.145.0** em ambiente Python separado, usando o lock com hashes:

```bash
.tools/bin/uv venv .tools/semgrep --python 3.12.12
.tools/bin/uv pip sync --python .tools/semgrep/bin/python --require-hashes tools/semgrep-requirements.lock
```

Instale Trivy **0.77.0** e Gitleaks **8.30.0** a partir das releases oficiais.
Antes de extrair/executar, compare SHA-256 do arquivo com o manifesto oficial da mesma
release. Os checksums macOS arm64 realmente testados estão em `docs/scanner-integrity.json`.
Para outra plataforma, obtenha/verifique seu artefato correspondente; não reutilize hashes
de macOS. O core não baixa binários nem instala dependências do consumidor.

Crie um manifesto de toolchain em local confiável, externo ao repositório consumidor.
Ele contém as chaves `semgrep`, `sca` e `gitleaks`, cada uma com caminho absoluto `path`
e digest `sha256`. Gere os digests somente de executáveis já revisados pelo operador.
O formato dos valores é descrito em [configuração](docs/configuration.md).
Não use manifesto recebido de PR. O hash do launcher Semgrep também exige proteção do
seu ambiente Python e das bibliotecas instaladas pelo lock.

## Executar a CLI

O exemplo abaixo usa caminhos locais que o operador deve substituir pelos seus caminhos
reais: consumidor autorizado, manifesto confiável e diretório de saída fora do consumidor.

```bash
security-pipeline scan --repo /caminho/consumidor --toolchain /caminho/confiavel/toolchain.json --profile default --output /caminho/relatorios
security-pipeline gate --report /caminho/relatorios/report.json --policy policies/default.yml --output /caminho/relatorios/gated.json
security-pipeline report --input /caminho/relatorios/gated.json --format markdown --output /caminho/relatorios/resumo.md
```

Se a CLI não estiver no PATH, use `.tools/bin/uv run --frozen` antes do comando.
`scan` publica `report.json` e `report.md`, inclusive quando um scanner falha. Códigos:
0 = aprovado; 1 = política reprovada; 2 = erro/entrada inválida; 3 = execução obrigatória
incompleta. Scanners ausentes, timeout, erros e relatórios parciais nunca produzem PASS.
Logs JSON contêm apenas scanner, status, duração e ID da execução.

Para importar saídas reais existentes sem executá-las:

```bash
security-pipeline normalize --input tests/fixtures/scanners --output /tmp/normalized.json
```

Essa importação retorna **3** e status incomplete: saídas importadas não comprovam execução.
`gate` recalcula o status, mas não autentica artifacts arbitrários de terceiros.
A política efetiva deve ser confiável; veja os ADRs de fronteiras de confiança.

## Qualidade local e GitHub

```bash
.tools/bin/uv run --frozen ruff check .
.tools/bin/uv run --frozen ruff format --check .
.tools/bin/uv run --frozen mypy
.tools/bin/uv run --frozen pytest
.tools/bin/uv run --frozen python scripts/export_schemas.py
git diff --exit-code -- schemas/
.tools/bin/uv run --frozen zizmor --offline .github/workflows/
GOBIN="$PWD/.tools/bin" go install github.com/rhysd/actionlint/cmd/actionlint@v1.7.7
.tools/bin/actionlint -shellcheck= .github/workflows/*.yml
```

Go 1.23+ é necessário para actionlint; a integração opcional ShellCheck está desativada.
O workflow `Qualidade` executa os checks em PRs/push para `main` sem segredos ou nuvem.
O administrador deve configurar rulesets e revisão CODEOWNERS. O check ainda se chama
`Qualidade M0` para preservar seu nome estável; também verifica os testes M1.
O CI de qualidade não executa scanners contra repositórios externos.

## Documentação e limites

- [Consumir o workflow e configurar rulesets](docs/github-integration.md).
- [Especificação](codex.md), [instruções](AGENTS.md), [plano](docs/implementation-plan.md) e [progresso](docs/progress.md).
- [Arquitetura](docs/architecture.md), [ADRs](docs/adr/) e [ameaças](docs/threat-model.md).
- [Contrato v1](docs/report-contract.md), [configuração](docs/configuration.md) e [cobertura dos scanners](docs/scanner-support.md).
- [Evidências reais de laboratório](docs/evidence/), [segurança](SECURITY.md) e [contribuição](CONTRIBUTING.md).

As regras SAST cobrem um padrão mínimo de execução dinâmica/processo por linguagem.
SCA foi exercitada com requirements Python, package-lock Node.js, pom.xml Java e
packages.config .NET. As quatro demos passaram no GitHub com zero findings.
Sem alvos SAST/manifests SCA suportados, o gate fica incompleto. Gitleaks examina o diretório,
sem histórico Git. Nenhum resultado comprova ausência de vulnerabilidades.

Para integrar no GitHub, copie [o chamador fixado por SHA](examples/github-consumer/security.yml) e configure o check obrigatório conforme [o guia de integração](docs/github-integration.md). Não herde secrets nem execute scripts do PR para tomar decisões de política.

## Container e IaC

Ative `iac_scanning: true` no workflow ou `--iac` na CLI. Container exige `container_scanning: true` e `container-image` por digest (CLI: `--container-image`). Namespaces permitidos: `docker.io/library/` e `ghcr.io/cosmess/`; plataforma linux/amd64, máximo 500 MB. Nenhuma imagem é executada, não há build ou Docker socket. Capacidades habilitadas passam a ser obrigatórias no gate. A imagem de referência dos testes tem vulnerabilidades conhecidas e não é recomendação de uso.

A release v0.1.0 usa wheel/sdist reproduzíveis e SHA256SUMS. O workflow de publicação só permite main e exige releases imutáveis habilitadas no GitHub. Tags existentes não são movidas nem assets sobrescritos. SBOM, DAST, assinatura/proveniência avançada e demais itens M4 permanecem fora desta versão.

## Desenvolvimento M4

Os incrementos pós-v0.1.0 são entregues em PRs separados. O primeiro adiciona [SBOM CycloneDX/Syft](docs/sbom.md), como inventário opcional sanitizado, sem representar aprovação de vulnerabilidades. Nuclei será limitado inicialmente a laboratório local e templates centrais revisados. Os assets imutáveis v0.1.0 não são alterados.

Nuclei opcional: consulte [execução em laboratório](docs/nuclei.md). O controle HTTP local não aceita alvos externos e possui check separado do Security Gate. Disponível no desenvolvimento M4, fora da release v0.1.0.

SARIF opcional: `security-pipeline sarif` exporta o relatório v1 para SARIF 2.1.0, validado contra o schema oficial; o envio ao Code Scanning é opcional e feito pelo consumidor. Consulte [exportação SARIF](docs/sarif.md). SARIF não é aprovação e não substitui o Security Gate.

Políticas Kubernetes opcionais: `security-pipeline kubernetes` avalia manifests estáticos com regras Rego centrais (Conftest fixado por hash), com check próprio. Consulte [políticas Kubernetes](docs/kubernetes.md). Não substitui o Security Gate.

Proveniência: o workflow manual `provenance.yml` atesta wheel/sdist com SLSA Build Provenance (Sigstore), verificável com `security-pipeline verify-release`. Consulte [proveniência](docs/provenance.md). Nível L2, sem atestação retroativa da v0.1.0.

AI Security Evals (controle): `security-pipeline ai-eval-lab` exercita o harness contra um respondedor de laboratório próprio; **não avalia modelo real nem reporta ASR de modelo**. Consulte [AI evals](docs/ai-eval.md).

DAST baseline: `security-pipeline zap-lab` executa o ZAP em modo passivo apenas contra o laboratório local do core, com check próprio. Consulte [ZAP](docs/zap.md). Não substitui o Security Gate.
