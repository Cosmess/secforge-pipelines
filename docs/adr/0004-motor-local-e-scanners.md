# ADR 0004 — Motor local M1 e confiança da execução

Data: 14/12/2026. Estado: aceita para M1.

Decisão: Semgrep CE 1.145.0, Trivy filesystem 0.77.0 para SCA e Gitleaks 8.30.0. As versões foram confirmadas nas ferramentas instaladas; não são dependências do pacote Python. O operador instala os scanners em diretório confiável externo ao consumidor e fornece `--toolchain` com caminhos absolutos e SHA-256. O runner verifica integridade e versão antes de executar. O pacote contém política e regras centrais. PyYAML 6.0.3 (MIT) implementa leitura segura com limites, sem aliases, tags arbitrárias ou chaves duplicadas.

Não baixar nem executar ferramentas indicadas pelo consumidor. `scan --policy` aceita política confiável do operador, fora do consumidor, e registra digest canônico do modelo, incluindo exceções. `gate` exige a mesma política efetiva e recalcula o resultado. Aprovação de exceção é estabelecida pelo processo confiável que publica a política; preencher campos em relatório ou PR consumidor não concede autorização.

O scanner opera em snapshot temporário (máximo 10 mil arquivos, 2 MiB por arquivo e 32 MiB total), sem symlinks e sem `.git`, ignores locais ou dependências instaladas. `.semgrepignore` vazio evita exclusões padrão; nosem e gitleaks:allow são ignorados. Não há build, shell ou scripts do consumidor. Ambiente mínimo, HOME privado, sem herança de tokens, stderr descartado, stdout limitado a 8 MiB em memória e timeout por processo/grupo de até 300 segundos. Somente o relatório canônico e Markdown são publicados.

Mapeamento: cada comando usa findings exit code 1. Códigos 0/1 exigem JSON válido, contrato conhecido e contagem coerente; qualquer outra saída, parsing parcial, erro Semgrep, ausência de alvos suportados ou falha de integridade não aprova. Status obrigatório diferente de completed retorna incomplete/3. `not_applicable` não é autorizado no M1; falta de cobertura é conservadoramente incompleta.

Importação offline (`normalize`) interpreta fixtures, mas marca scanners como skipped: artifacts arbitrários não comprovam execução. O comando `gate` é uma ferramenta local para operadores confiáveis, não autentica artifacts de terceiros. O bootstrap e autenticação entre jobs ficam para M2.

Consequências: compatibilidade operacional inicial POSIX (Linux/macOS); Windows nativo ainda não suportado pelo runner. O hash do launcher Semgrep não autentica sozinho seu ambiente Python: instalar pelo lock `tools/semgrep-requirements.lock` em ambiente protegido. Ele fixa Pydantic 2.11.7 por incompatibilidade observada com a resolução transitiva original. Trivy precisa da base pública de vulnerabilidades; falha no download bloqueia o gate. Não há cache compartilhado do consumidor. Não há prometida hermeticidade do runner ou ausência de falhas nos scanners.

Licenças consultadas: [Semgrep CE LGPL-2.1](https://github.com/semgrep/semgrep/blob/v1.145.0/LICENSE), [Trivy Apache-2.0](https://github.com/aquasecurity/trivy/blob/v0.77.0/LICENSE), [Gitleaks MIT](https://github.com/gitleaks/gitleaks/tree/v8.30.0). São executáveis separados, sem redistribuição de binários neste repositório. Downloads Gitleaks/Trivy foram verificados contra checksums da mesma release oficial; valores estão em `docs/scanner-integrity.json`. Isso depende da confiança no publicador GitHub, não substitui assinatura independente.

Referências: [CLI Semgrep](https://semgrep.dev/docs/cli-reference), [CLI Gitleaks](https://github.com/gitleaks/gitleaks/tree/v8.30.0), [Trivy](https://github.com/aquasecurity/trivy/tree/v0.77.0), [PyYAML safe_load](https://pyyaml.org/wiki/PyYAMLDocumentation). Flags também foram conferidas pelo `--help` das versões efetivamente instaladas.
