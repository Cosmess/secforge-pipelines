# ADR 0003 — Contratos estruturais v1 no M0

Data: 14/12/2026. Estado: aceita para M0.

Decisão: implementar campos obrigatórios do relatório e política, recusando propriedades desconhecidas, tipos coercíveis, digests inválidos e caminhos absolutos/traversal. Incluir versão da estratégia de fingerprint e scanners solicitados. Política efetiva é referenciada por ID, versão e digest. Exceções exigem fingerprint exato e metadados de revisão; sua autorização e expiração serão avaliadas em M1.

Não expor snippets, valores de segredo ou metadata livre. Os campos opcionais de pacote, imagem, evidências, CVSS e metadata allowlisted serão introduzidos com seus adaptadores e fixtures no milestone correspondente. Essa redução inicial de escopo evita declarar semântica ainda não testada; alterações incompatíveis após publicação exigem nova versão.

Consequências: schemas verificam forma; não verificam contagens cruzadas, existência da aprovação, resultado do gate ou correspondência do digest a uma política. Timestamps exigem data válida em UTC com `Z`; consumidores do schema devem ativar verificação de formatos. Expiração será avaliada em M1. Caminhos inicialmente aceitam subconjunto conservador ASCII relativo. A fixture usa status `incomplete`, dados e digests sintéticos: nunca representa uma execução real. O fingerprint ainda não é calculado.

A CLI aceita JSON até 2 MiB. `validate-policy` usa JSON no M0; suporte a YAML seguro será adicionado em M1. Os comandos scan/normalize/gate/report não são publicados antes de terem implementação real.
