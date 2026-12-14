# Arquitetura M0

O pacote `security_pipeline` expõe modelos Pydantic e CLI argparse. A CLI lê JSON com limite de tamanho e valida o modelo; não invoca subprocessos, rede, scanner ou gate. `scripts/export_schemas.py` publica schemas derivados e os testes detectam divergência. As fixtures pertencem somente aos testes.

Fluxo atual: arquivo JSON local → limite de 2 MiB → modelo v1 → resposta JSON com `scope: contract_only`. Entrada inválida retorna 2, sem refletir dados recebidos. Arquivos são abertos somente para leitura; o caminho da CLI é uma escolha explícita do operador local, sem execução de conteúdo. Paths de findings seguem uma allowlist relativa conservadora.

Fronteiras futuras: `execution` controla processos, timeouts e códigos; `adapters` interpreta saídas; `normalization` redige/deduplica; `policies` aplica decisões puras; `reporting` publica evidências. Esses módulos só serão criados quando houver implementação e testes.

Decisões: [stack](adr/0001-stack-e-reprodutibilidade.md), [confiança](adr/0002-fronteiras-de-confianca.md), [contratos](adr/0003-contratos-iniciais.md). A topologia completa pretendida permanece em `codex.md`; não representa recursos entregues.
