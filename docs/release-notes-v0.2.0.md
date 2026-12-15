# v0.2.0 — M4: SBOM, SARIF, DAST, Kubernetes, proveniência e controles de IA

Segunda release. Mantém o núcleo da v0.1.0 (Semgrep, Trivy, Gitleaks, relatório `security-report/v1`, gate determinístico e workflows reutilizáveis) e adiciona capacidades opcionais, cada uma com ADR, testes, evidência real no GitHub e check próprio, independentes do Security Gate.

Novidades: inventário SBOM CycloneDX 1.6 (Syft), exportação SARIF 2.1.0, políticas Kubernetes (Conftest/Rego centrais), DAST baseline passivo (ZAP) e Nuclei, ambos restritos a laboratórios próprios, controle de AI Security Evals em laboratório próprio, atestação de proveniência SLSA Build L2 com `verify-release` e medições de gate e latência. Esta release é a primeira a ser publicada somente após a atestação e a verificação das distribuições.

Limites importantes: DAST e IA operam apenas em laboratórios do core e não medem aplicações reais nem modelos reais; **nenhum ASR de modelo é reportado**. O exportador para o projeto 02 não foi implementado (sem contrato de ingestão). A proveniência corresponde a SLSA Build L2. Nada aqui garante ausência de vulnerabilidades.

Instalação do pacote requer Python 3.12; execução de scanners suporta Linux/macOS. Os binários dos scanners não são distribuídos. Verifique a integridade com SHA256SUMS e a proveniência com `security-pipeline verify-release` (veja `docs/provenance.md`). A v0.1.0 e seus assets imutáveis permanecem preservados.
