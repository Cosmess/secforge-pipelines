# Primeira execução — v0.1.0

## GitHub Actions

Copie `examples/github-consumer/security.yml` para `.github/workflows/security.yml` do consumidor. Preserve o SHA completo; escolha uma revisão validada e atualize por PR. A execução padrão exige SAST/SCA/secrets, sem secrets herdados ou credenciais de nuvem. Configure a ruleset para exigir o check final observado no chamador, conforme `github-integration.md`.

Para IaC, adicione `iac_scanning: true`. Para container, adicione `container_scanning: true` e `container-image: docker.io/library/NOME@sha256:DIGEST_REVISADO`, substituindo nome/digest por uma referência real previamente verificada. Só os namespaces `docker.io/library/` e `ghcr.io/cosmess/` estão habilitados nesta release. Não use tag móvel. Uma capacidade habilitada é obrigatória; falta de alvo, erro ou download incompleto bloqueia o gate.

## CLI local

Requisitos: Linux/macOS, Python 3.12.12 e uv 0.9.17. Em checkout limpo:

```bash
python3 -m venv .tools
.tools/bin/python -m pip install uv==0.9.17
.tools/bin/uv sync --frozen
.tools/bin/uv run --frozen security-pipeline --help
.tools/bin/uv run --frozen security-pipeline validate-policy --policy policies/default.yml
```

Para instalar o pacote de release, baixe wheel e SHA256SUMS da release GitHub, compare o hash antes de instalar em ambiente virtual. Scanners continuam sendo ferramentas separadas: instale as versões de `scanner-support.md`, confira hashes das releases oficiais e gere toolchain confiável segundo `configuration.md`.

O comando `scan` recebe `--repo`, `--toolchain` e `--output` fora do consumidor. Adicione `--iac` para IaC e `--container-image` para uma imagem permitida por digest. O core não executa imagem, Dockerfile, script, build ou restore do consumidor. Trivy precisa baixar sua base pública; indisponibilidade resulta em falha fechada.

Exit codes: 0 aprovado; 1 política reprovada; 2 erro/entrada inválida; 3 execução obrigatória incompleta. Os relatórios incluem findings ativos, status dos scanners, política/digests e motivos do gate. Nunca interprete a validação estrutural isolada como aprovação.

Para reproduzir os testes: `uv run --frozen pytest`, Ruff, mypy, actionlint e zizmor conforme README. Exemplos não são APIs implantáveis; são fontes/manifests para análise estática. Ausência de findings não comprova segurança.

Publicação no GitHub Actions: a consulta da configuração de imutabilidade exige Administration:read, permissão que não é concedida ao publicador. A política deve ser verificada administrativamente antes do dispatch; o input booleano immutable-policy-confirmed registra essa pré-condição e o script exige seu valor verdadeiro. Após publicar, a API da release deve retornar immutable=true; caso contrário a execução falha. Não é usado token administrativo no job.

Na v0.1.0, IaC é explicitamente restrito a Dockerfile (--misconfig-scanners=dockerfile), o formato exercitado nos controles. Outros formatos só serão habilitados com testes e revisão próprios. Em tentativas de container que falharam antes da análise, image_digest registra o alvo solicitado e não comprova conclusão.
