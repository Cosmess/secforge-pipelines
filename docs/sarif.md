# Exportação SARIF — M4

Disponível no desenvolvimento pós-v0.1.0; não altera os assets imutáveis da release v0.1.0. Decisões e limites: [ADR 0010](adr/0010-exportacao-sarif.md).

```bash
security-pipeline sarif --input report.json --output report.sarif
```

Converte um `security-report/v1` válido em SARIF 2.1.0. O comando só lê o relatório e escreve o arquivo (atomicamente); não executa scanners, não acessa a rede e não reavalia a política. Retorna 0 quando exporta e 2 para entrada inválida, sem criar o arquivo. A saída informa `scope: findings_only`.

**SARIF não é aprovação.** Um arquivo sem resultados pode vir de execução incompleta. Consulte `runs[0].invocations[0]`: `executionSuccessful`, `properties.gateStatus` e as notificações de scanners não concluídos. O Security Gate continua sendo a decisão.

## Publicar no Code Scanning (opcional, a cargo do consumidor)

O core não envia nada ao GitHub. Para publicar, o workflow do consumidor precisa de `security-events: write` somente no job de upload, com Code Scanning disponível para o repositório:

```yaml
permissions:
  contents: read
jobs:
  upload:
    permissions:
      contents: read
      security-events: write
    runs-on: ubuntu-24.04
    steps:
      - uses: github/codeql-action/upload-sarif@<SHA completo revisado>
        with:
          sarif_file: report.sarif
```

Fixe a action por SHA completo revisado. Envie apenas relatórios gerados pelo core fixado; não use `pull_request_target` com código do PR. Findings em PRs de forks não recebem permissão de escrita.

## Mapeamento resumido

| Relatório v1 | SARIF |
|---|---|
| `scanner_id` + `rule_id` | `ruleId` `scanner/regra` |
| `severity` critical/high | `level` error |
| `severity` medium/unknown | `level` warning |
| `severity` low/info | `level` note |
| `fingerprint` | `partialFingerprints["secforgeFingerprint/v1"]` |
| `location.path` / `line` | `artifactLocation.uri` (`%SRCROOT%`) / `region.startLine` |
| `cwe`, `cve`, `category`, `confidence` | `properties` |

O schema oficial vendorizado está em `schemas/vendor/sarif-2.1.0/` (commit e blobs em `SOURCE.json`) e é usado somente nos testes. Não houve upload real ao GitHub Code Scanning nesta entrega; a validação é estrutural contra o schema oficial usando relatórios reais de `docs/evidence`.
