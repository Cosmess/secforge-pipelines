# Arquitetura atual — M3 / v0.1.0

Container e IaC usam Trivy image/config em processos separados, sem Docker socket/build/execução de imagem. Jobs opt-in tornam-se dependências obrigatórias do agregador quando habilitados. O core verifica imagens por digest/namespace e usa checks IaC embutidos no binário fixado. A release constrói wheel/sdist duas vezes em job de leitura; só o publicador de main recebe contents:write e exige imutabilidade antes de criar tag/assets. ADR 0007 detalha limites e decisões.

O workflow central reutilizável chama três jobs isolados e um gate final com nome estável. Cada scanner carrega core/regras/política por segundo checkout imutável e publica relatório canônico redigido. O módulo `github` agrega apenas artifacts selecionados por IDs dos produtores da chamada, confronta origem/versão/política/regras e exige sucesso dos jobs antes de avaliar o gate. O consumidor nunca fornece scripts de decisão. ADR 0006 e `github-integration.md` descrevem a fronteira e a configuração administrativa necessária.

O core local separa `execution` (processos, integridade, timeout), `adapters` (parsing allowlisted), `pipeline` (snapshot/orquestração), `policies` (gate puro), `reporting` (JSON/Markdown atômicos) e `config` (política/entradas limitadas). O contrato Pydantic continua sendo a fonte dos schemas. Scanners são processos externos confiáveis, sem dependências do consumidor instaladas.

Fluxo de execução: política confiável → snapshot limitado sem symlinks → validação de toolchain/versão → scanner sem shell/credenciais → parsing em memória → redação por construção → fingerprint/deduplicação → gate → publicação mesmo em falha. Importação offline mantém o status incompleto e não estabelece origem confiável.

Novas decisões: ADRs 0004 e 0005. Os parágrafos abaixo registram o estado histórico do M0, substituído pelo motor local nos pontos indicados.

O pacote `security_pipeline` expõe modelos Pydantic e CLI argparse. A CLI lê JSON com limite de tamanho e valida o modelo; não invoca subprocessos, rede, scanner ou gate. `scripts/export_schemas.py` publica schemas derivados e os testes detectam divergência. As fixtures pertencem somente aos testes.

Fluxo atual: arquivo JSON local → limite de 2 MiB → modelo v1 → resposta JSON com `scope: contract_only`. Entrada inválida retorna 2, sem refletir dados recebidos. Arquivos são abertos somente para leitura; o caminho da CLI é uma escolha explícita do operador local, sem execução de conteúdo. Paths de findings seguem uma allowlist relativa conservadora.

Fronteiras futuras: `execution` controla processos, timeouts e códigos; `adapters` interpreta saídas; `normalization` redige/deduplica; `policies` aplica decisões puras; `reporting` publica evidências. Esses módulos só serão criados quando houver implementação e testes.

Decisões: [stack](adr/0001-stack-e-reprodutibilidade.md), [confiança](adr/0002-fronteiras-de-confianca.md), [contratos](adr/0003-contratos-iniciais.md). A topologia completa pretendida permanece em `codex.md`; não representa recursos entregues.
