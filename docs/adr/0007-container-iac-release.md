# ADR 0007 — Container/IaC e primeira release

Data: 14/12/2026. Estado: aceita; release v0.1.0 publicada e verificada como imutável.

Decisão: manter Trivy 0.77.0 para image/config, com processos isolados e o mesmo contrato de falha. IaC usa checks embutidos no binário (`--skip-check-update`), sem download de regras móveis. O snapshot não executa Dockerfile, Terraform ou dependências. Imagens são recuperadas somente de namespaces públicos allowlisted (`docker.io/library/` e `ghcr.io/cosmess/`), com digest SHA-256 obrigatório, plataforma linux/amd64 e limite de 500 MB. Não há Docker socket, daemon, build ou execução de imagem.

Container/IaC são opt-in; quando solicitados tornam-se obrigatórios, inclusive no agregador. Falha, timeout, ausência de alvos/checks ou artifact inválido nunca aprova. A análise de imagem grava o digest analisado em `Scanner.image_digest`; não publica URLs de registry nem metadata livre. O campo opcional é introduzido antes da primeira release pública do contrato v1. Fingerprints de container incluem digest, pacote/versão/advisory; IaC inclui regra e caminho.

Os exemplos IaC são Dockerfiles locais. A referência de imagem veio do [catálogo oficial docker-library](https://github.com/docker-library/repo-info/blob/master/repos/alpine/tag-details.md): Alpine 3.24.4 linux/amd64, digest `sha256:0f49f331d9212aff11b932863be4eb01cdf962969aa86dab7d1ee21ac6f5f52b`. A análise real encontrou vulnerabilidades; isso é controle positivo, não imagem recomendada ou exemplo de zero findings. Nenhum alvo externo foi submetido a testes ativos.

Release: SemVer 0.1.0, wheel/sdist e hashes; tag completa aponta ao commit integrado após CI. Releases imutáveis devem estar habilitadas no GitHub antes da publicação. Não haverá tag móvel v0/v1, alteração de tag existente ou sobrescrita de assets. Assinatura/proveniência avançada permanece M4. A revisão de licenças é registrada separadamente; não equivale a certificação de conformidade.

Publicação no GitHub Actions: a consulta da configuração de imutabilidade exige Administration:read, permissão que não é concedida ao publicador. A política deve ser verificada administrativamente antes do dispatch; o input booleano immutable-policy-confirmed registra essa pré-condição e o script exige seu valor verdadeiro. Após publicar, a API da release deve retornar immutable=true; caso contrário a execução falha. Não é usado token administrativo no job.

Na v0.1.0, IaC é explicitamente restrito a Dockerfile (--misconfig-scanners=dockerfile), o formato exercitado nos controles. Outros formatos só serão habilitados com testes e revisão próprios. Em tentativas de container que falharam antes da análise, image_digest registra o alvo solicitado e não comprova conclusão.
