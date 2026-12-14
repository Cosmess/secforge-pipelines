# SecForge Pipelines

Biblioteca open source de segurança como código. **Estado atual: M0 — fundação.**
Há contratos JSON v1, validação estrutural e CI de qualidade. Scanners e gate de segurança
serão implementados em milestones seguintes; este projeto ainda não é um MVP utilizável.
Licença Apache-2.0 preservada do repositório original.

## Executar localmente

Requisitos: Git, Python 3.12.12 e uv 0.9.17. Instale uv em ambiente isolado:

```bash
git clone https://github.com/Cosmess/secforge-pipelines.git
cd secforge-pipelines
python3 -m venv .tools
.tools/bin/python -m pip install uv==0.9.17
.tools/bin/uv sync --frozen
.tools/bin/uv run --frozen security-pipeline --help
.tools/bin/uv run --frozen security-pipeline validate-report --input tests/fixtures/report.v1.json
.tools/bin/uv run --frozen security-pipeline validate-policy --input tests/fixtures/policy.v1.json
```

uv provisiona a versão de Python fixada se necessário. No Windows use os executáveis
equivalentes em `Scripts`. O arquivo de política aceito nesta etapa é **JSON**;
loader YAML e avaliação de política pertencem ao M1.

Retorno 0 significa contrato estrutural válido, nunca aprovação de segurança.
Retorno 2 indica entrada inválida ou erro operacional, com mensagem JSON genérica.
Erros de argumentos usam o diagnóstico padrão do argparse e retorno 2.
Os códigos 1 (gate reprovado) e 3 (execução obrigatória incompleta) ficam reservados
para M1. `scan`, `normalize`, `gate` e `report` ainda não existem.

## Verificações de qualidade

```bash
.tools/bin/uv run --frozen ruff check .
.tools/bin/uv run --frozen ruff format --check .
.tools/bin/uv run --frozen mypy
.tools/bin/uv run --frozen pytest
.tools/bin/uv run --frozen python scripts/export_schemas.py
git diff --exit-code -- schemas/
.tools/bin/uv run --frozen zizmor --offline .github/workflows/
```

Para actionlint, é necessário Go 1.23 ou superior:

```bash
GOBIN="$PWD/.tools/bin" go install github.com/rhysd/actionlint/cmd/actionlint@v1.7.7
.tools/bin/actionlint -shellcheck= .github/workflows/ci.yml
```

ShellCheck não faz parte desta etapa; a opção acima desativa somente essa integração
opcional. Não há comandos shell recebidos de usuários ou scanners.

## Executar no GitHub

Abra um PR para `main`: o workflow `Qualidade` executa instalação travada, lint,
formatação, tipos, testes/cobertura, comparação dos schemas, zizmor e actionlint.
Também executa em push para `main`, sem segredos ou credenciais de nuvem.
O administrador deve exigir revisão CODEOWNERS e o check `Qualidade M0` nas rulesets.
Essas configurações administrativas não são aplicadas pelo YAML.
Não há reusable workflow de segurança para consumidores no M0.

## Contratos e documentação

- [Especificação integral](codex.md) e [instruções permanentes](AGENTS.md).
- [Plano incremental](docs/implementation-plan.md) e [progresso/evidências](docs/progress.md).
- [Decisões arquiteturais](docs/adr/) e [modelo de ameaças](docs/threat-model.md).
- [Schemas v1](schemas/) gerados dos [modelos](src/security_pipeline/models.py).
- [Fixtures sintéticas](tests/fixtures/): digests ilustrativos e status incompleto; não são scans.
- [Segurança](SECURITY.md) e [contribuição](CONTRIBUTING.md).

Os schemas proíbem campos desconhecidos e não admitem valores de segredo/snippets.
Isso não substitui redação de conteúdo livre, autenticação de origem ou validação
semântica de resultados. Esses controles serão desenvolvidos com o motor em M1.
