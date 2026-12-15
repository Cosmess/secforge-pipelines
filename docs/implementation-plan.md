# Plano incremental

Cada etapa exige testes, atualização de progresso e PR em português para `main`.

| Etapa | Incrementos | Critério de saída |
|---|---|---|
| M0 | Instruções/ADRs; pacote/CLI; contratos/fixtures; testes/CI; evidências | Instalação limpa, ajuda, schemas válidos e testes passando |
| M1 | Loader YAML limitado; runner seguro; fixtures reais sanitizadas; adaptadores Semgrep/SCA/Gitleaks; normalização/redação; política/exceções; relatórios | High reprova; limpo completo passa; falha obrigatória bloqueia; segredo nunca persiste |
| M2 | Bootstrap confiável; workflows reutilizáveis; artifacts; check estável; quatro exemplos; actionlint e zizmor | Demos positivas e negativas reais no GitHub, sem nuvem e sem falso PASS |
| M3 | Container/IaC; documentação operacional; licenças; release imutável v0.1 | Release reproduzível com evidências e threat model revisado |
| M4 | SBOM/SARIF; Nuclei local; DAST; proveniência; Kubernetes/IA; exportador condicionado ao contrato | Um recurso por PR, alvos autorizados e contratos definidos; ver estado final em `docs/progress.md` |

M1 deve começar pelos testes de contrato e critérios de falha, antes do gate. Não escolher engine SCA/IaC nem versões de scanners no M0. Não criar diretórios vazios, workflows sem implementação ou exemplos que aleguem cobertura inexistente.
