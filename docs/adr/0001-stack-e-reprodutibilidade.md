# ADR 0001 — Stack e reprodutibilidade

Data: 14/12/2026. Estado: aceita para M0.

Contexto: biblioteca independente, sem serviço externo obrigatório. A licença Apache-2.0 já existe no repositório e foi preservada.

Decisão: Python 3.12.12, argparse da biblioteca padrão e Pydantic 2 para modelos. Schemas Draft 2020-12 são gerados dos modelos para evitar duas fontes de verdade. uv 0.9.17 resolve dependências em `uv.lock`, incluindo hashes e transitivas; CI usa `--frozen`. Ruff, mypy, pytest, jsonschema e zizmor fazem a verificação local e remota. Não há plugins nem engine YAML no M0.

Consequências: suporte inicial limitado a Python 3.12; atualização por PR com testes. Validação estrutural não comprova execução nem validade de uma aprovação. YAML, execução e gate ficam para M1. A ferramenta uv é bootstrap fixado por versão via pip; os hashes das dependências do projeto ficam no lock. Runners e índices de pacotes continuam sendo dependências de confiança.

Referências oficiais consultadas: [Pydantic](https://docs.pydantic.dev/latest/), [uv lock/sync](https://docs.astral.sh/uv/concepts/projects/sync/), [argparse](https://docs.python.org/3.12/library/argparse.html), [pytest](https://docs.pytest.org/en/stable/), [Ruff](https://docs.astral.sh/ruff/), [mypy](https://mypy.readthedocs.io/), [jsonschema](https://python-jsonschema.readthedocs.io/), [zizmor](https://docs.zizmor.sh/).

Licenças diretas: Pydantic, pytest, Ruff, mypy, jsonschema e uv: MIT; pytest-cov: MIT; hatchling: MIT; zizmor: MIT. Actions checkout/setup-python: MIT. Versões efetivamente instaladas e metadados de licença são registrados em `docs/dependencies.json`. Revisão não equivale a auditoria das transitivas nem declaração de ausência de vulnerabilidades.
