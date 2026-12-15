# ADR 0010 — Exportação SARIF opcional

Data: 15/12/2026. Estado: aceita; implementada no desenvolvimento M4, fora da release v0.1.0.

SARIF 2.1.0 (OASIS) é um formato de exportação dos findings já normalizados e redigidos do `security-report/v1`. O relatório v1 continua sendo a fonte canônica e o contrato não é alterado. SARIF não substitui o Security Gate nem representa aprovação.

**Decisão: o core gera o arquivo; o envio ao GitHub Code Scanning fica a cargo do consumidor.** O upload exige `security-events: write`, permissão que os workflows reutilizáveis não possuem (apenas `contents: read`). Conceder essa permissão ao core ampliaria a superfície de ataque e dependeria de recursos do plano do repositório (Code Scanning em repositórios privados). O consumidor que desejar publicar adiciona o passo `github/codeql-action/upload-sarif` com SHA fixado no próprio workflow, conforme `docs/sarif.md`.

Mapeamento:

- Cada par scanner/regra vira uma regra `scanner_id/rule_id`; título vira `shortDescription` e a remediação, quando existe, vira `help`.
- Severidade: critical/high → `error`; medium/unknown → `warning`; low/info → `note`. O valor original é preservado em `properties.severity`.
- O fingerprint do relatório é exportado como `partialFingerprints["secforgeFingerprint/v1"]`, mantendo a identidade estável entre execuções. O hash não contém o valor de segredos (ADR 0005).
- Localização usa somente o path relativo já validado, codificado como URI com `uriBaseId` `%SRCROOT%`; sem paths da máquina.
- Ordem determinística (fingerprint e regra), sem timestamps, para saídas reproduzíveis.

Semântica de execução: resultados vazios não significam aprovação. `invocations[0]` informa `executionSuccessful` (verdadeiro somente com gate `pass`/`fail` e todos os scanners concluídos), `properties.gateStatus`, `properties.approval = false` e uma notificação por scanner que não concluiu. Um relatório `incomplete` exporta SARIF sem findings, porém marcado como execução malsucedida.

Validação: schema oficial SARIF 2.1.0 (JSON Schema draft-04) vendorizado por commit e blob em `schemas/vendor/sarif-2.1.0/SOURCE.json`; os testes validam relatórios reais registrados em `docs/evidence`. Licença: conteúdo do repositório OASIS sob as políticas RF on RAND da OASIS; o arquivo LICENSE.md foi preservado. O schema é usado apenas em testes e não é distribuído no wheel.

Limites: não inclui `codeFlows`, trechos de código, `fixes`, regras de supressão nem `taxa` CWE; CWE/CVE ficam em `properties`. Mapeamento de exceções de política para `suppressions` não é feito. Limites do GitHub (tamanho, número de resultados) não são aplicados pelo exportador.

Referências: [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), [suporte SARIF do GitHub](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning), [repositório OASIS](https://github.com/oasis-tcs/sarif-spec/tree/a560296ca8c921f3bdb8d4a8db57ab83dae968a7).
