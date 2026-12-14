# v0.1.0 — MVP de pipelines de segurança

Primeira release com CLI Python e workflows reutilizáveis para Semgrep, Trivy filesystem/image/config e Gitleaks. Inclui relatório JSON v1, Markdown, política determinística, exceções precisas com expiração e falha fechada para controles obrigatórios.

O core é recuperado por checkout separado fixado por SHA. Scanners são verificados por versão/hash; artifacts redigidos são agregados por IDs imutáveis. Imagens exigem digest e namespace allowlisted, sem Docker socket/build/execução. IaC usa checks embutidos no Trivy fixado.

Exemplos estáticos Python, Node.js, Java e .NET foram exercitados em GitHub Actions. Regras SAST são mínimas e não representam cobertura completa de linguagens ou OWASP. O exemplo .NET usa packages.config. Não há dashboard, deploy, DAST ou credenciais de nuvem obrigatórias.

Consulte README, docs/github-integration.md, docs/scanner-support.md, docs/troubleshooting.md e SECURITY.md. Instalação do pacote requer Python 3.12; execução de scanners suporta Linux/macOS. O workflow usa Ubuntu 24.04 e plataforma de imagem linux/amd64.

Assets wheel/sdist são construídos duas vezes e comparados; SHA256SUMS permite verificar integridade. A release usa proteção de imutabilidade do GitHub, sem tags móveis. Sem prometer ausência de vulnerabilidades.
