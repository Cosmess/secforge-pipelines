# Histórico

## 0.2.0 — M4 (15/12/2026)

- SBOM CycloneDX 1.6 com Syft 1.57.2 fixado, saída sanitizada e workflow opcional.
- Nuclei 3.11.1 restrito a laboratório HTTP local controlado, com check separado do Security Gate.
- Exportação SARIF 2.1.0 opcional (`security-pipeline sarif`), validada contra o schema oficial; sem upload pelo core.
- Políticas Kubernetes opcionais com Conftest 0.71.1 fixado e regras Rego centrais (`security-pipeline kubernetes`).
- Workflow manual de atestação de proveniência SLSA para distribuições e `security-pipeline verify-release` (checksums e atestações, falha fechada).
- DAST baseline passivo com OWASP ZAP 2.17.1 restrito ao laboratório local (`security-pipeline zap-lab`).
- Controle de AI Security Evals em laboratório próprio (`security-pipeline ai-eval-lab`), sem avaliação de modelo real.
- Medições de gate e latência sobre evidências reais (`scripts/measure_quality.py`).
- A release v0.1.0 e seus assets imutáveis permanecem inalterados.

## 0.1.0 — MVP M0–M3

- Trivy image/config com digest/namespace allowlisted, checks embutidos e integração opt-in obrigatória no gate.
- Exemplos IaC e imagem de referência exercitados realmente, sem build, Docker socket ou execução.
- Quickstart, tabela de cobertura, configuração, política, troubleshooting, threat model e revisão de licenças.
- Build reproduzível de wheel/sdist, manifesto SHA256SUMS e publicação GitHub imutável, sem tags móveis.
- Mantidos JSON v1, scanner status explícito, redação e falha fechada; sem funcionalidades M4 nesta release.

## Não publicado — M2

- Workflows reutilizáveis SAST/SCA/secrets, core fixado em checkout separado e ferramentas verificadas por hash.
- Agregação por IDs imutáveis de artifacts, correlação de origem e gate final fail-closed.
- Exemplos estáticos Python, Node.js, Java e .NET com evidências reais de aprovação, reprovação e execução incompleta no GitHub.
- Documentação de consumo/rulesets e testes de adulteração de artifacts e resultados de jobs.

## Não publicado — M1

- Runner POSIX seguro com snapshot, integridade, limites e timeout.
- Adaptadores Semgrep 1.145.0, Trivy filesystem 0.77.0 e Gitleaks 8.30.0 baseados em saídas reais sanitizadas.
- Normalização, redação, fingerprints, deduplicação, JSON/Markdown e CLI end-to-end.
- Loader YAML limitado, política default, gate determinístico e exceções precisas com expiração.
- Testes defensivos e evidências reais de laboratório; sem avanço aos workflows reutilizáveis M2.

## 0.0.1 — Fundação M0 (sem release publicada)

- Modelos e schemas v1, fixtures sintéticas e CLI de validação estrutural.
- Testes, lint, tipos, CI, instruções permanentes e decisões arquiteturais.
- Nenhum scanner, motor de políticas ou workflow reutilizável entregue nesta etapa.
