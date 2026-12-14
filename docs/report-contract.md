# Contratos v1

M3/v0.1.0 acrescenta `Scanner.image_digest` opcional para registrar a identidade imutável da imagem analisada. O campo foi incorporado antes da primeira release pública do contrato. Container/IaC habilitados são scanners obrigatórios adicionais; o gate também verifica sua conclusão e presença no relatório. Os demais campos e enums v1 foram preservados.

Atualização M1: o gate agora verifica contagens, duplicatas e digest da política, recalcula o status e aplica exceções confiáveis não expiradas. Scanners possuem `engine`, `binary_digest` e `rules_digest` opcionais; fixtures/schemas foram atualizados. Ver ADR 0005 para compatibilidade e estratégia de fingerprint. Relatórios não autenticam origem por si só.

Schemas: `schemas/report.v1.schema.json` e `schemas/policy.v1.schema.json`, Draft 2020-12. A fonte é `src/security_pipeline/models.py`; execute `scripts/export_schemas.py` após alterar os modelos e revise o diff. Propriedades desconhecidas são recusadas, inclusive em objetos aninhados. Consumidores devem habilitar a validação de formatos para `date-time`.

Relatório: versão `1.0.0`, UUID v4 por execução, timestamps UTC `Z`, IDs GitHub numéricos representados por strings e IDs locais nulos. Digests e fingerprints usam `sha256:` seguido de 64 caracteres hexadecimais minúsculos. Severidades e status seguem os enums da especificação. `fingerprint_strategy_version` registra o contrato da estratégia, ainda sem gerador em M0. `requested_scanners` registra a solicitação; `policy` referencia a política efetiva por ID/versão/digest. Não persistir valores ou hashes simples de segredos.

Política: scanners obrigatórios, máximos tolerados por severidade, bloqueio de segredos e falha obrigatória fechada. Exceções exigem fingerprint exato, responsável, justificativa, aprovação/referência confiável, expiração, ticket e política. O schema exige os dados; sua veracidade, expiração e aplicação serão verificadas pelo motor M1. Limiares ausentes de low/info são nulos e não introduzem limite implícito.

Validação estrutural não recalcula digests, não confere contagens cruzadas e não autentica os campos de origem ou gate. A fixture canônica está deliberadamente incompleta, com um finding sintético e scanners obrigatórios ausentes. Não houve execução de Semgrep.

Mudanças incompatíveis em contrato publicado exigem nova versão e guia de migração. Campos opcionais futuros só serão adicionados com fixtures e testes dos adaptadores correspondentes; veja ADRs 0003 e 0005. Não há API HTTP nesta etapa; exportação local Markdown está disponível.
