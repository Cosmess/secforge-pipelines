# Progresso do projeto

Data de referência: 14/12/2026, America/Sao_Paulo. Escopo atual autorizado: M1. M0 já mesclado pelo PR #1.

## Entregas

- [x] Leitura integral da especificação e inspeção do Git; remoto inicialmente apenas README e licença Apache-2.0.
- [x] Especificação copiada sem alterações para a raiz; AGENTS.md e regras de contribuição em português.
- [x] Plano incremental e ADRs de stack, fronteiras de confiança e contratos iniciais.
- [x] Pacote Python 3.12.12, argparse, Pydantic, dependências diretas fixadas e uv.lock com hashes/transitivas.
- [x] Modelos/schemas v1 e fixtures sintéticas válidas, sem scanner fictício.
- [x] CLI --help, validação JSON de relatório/política e erros estruturados sem refletir entrada.
- [x] CI de Ruff, formatação, mypy, pytest/cobertura, schemas, actionlint e zizmor.
- [x] README com execução local/GitHub, SECURITY.md, threat model e CODEOWNERS.
- [x] Instalação a partir de clone limpo local: `uv sync --frozen`, ajuda, validação das duas fixtures, Ruff, mypy, 35 testes e comparação de schemas passaram.
- [x] Evidência remota: [CI #1](https://github.com/Cosmess/secforge-pipelines/actions/runs/49357317578) concluiu com `success` para o commit `67ee4a0` no [PR #1](https://github.com/Cosmess/secforge-pipelines/pull/1), incluindo todos os checks em Linux.

Critérios técnicos de aceite M0 atendidos. O usuário autorizou o merge dos PRs sem novo aceite pessoal, condicionado aos checks e proteções do GitHub.

## Resultados locais reais

Ambiente: macOS arm64, CPython 3.12.12 provisionado por uv 0.9.17. Dependências instaladas com `uv sync --frozen`.

| Verificação | Resultado |
|---|---|
| Ruff check e format | Passaram, seis arquivos Python formatados |
| mypy estrito | Passou, três arquivos de código fonte |
| pytest -q | 35 testes passaram; cobertura de linhas/branches do código atual 100% (mínimo 85%) |
| Schema/fixture + ausência de drift | Passou para relatório e política |
| CLI --help | Retorno 0 |
| zizmor 1.18.0 --offline | Retorno 0, sem findings |
| actionlint 1.7.7 -shellcheck= | Retorno 0, sem diagnósticos |

Testes incluem enums/tipos inválidos, propriedades desconhecidas, campos obrigatórios ausentes, digest/UUID inválidos, datas inválidas, traversal/paths absolutos, limite de tamanho, JSON truncado, bytes inválidos, arquivo ausente e comando scan indisponível. A cobertura não comprova segurança nem mede scanners inexistentes.

## Decisões e limites

CLI valida JSON nesta etapa; YAML seguro, validação semântica, exceções e motor de gate são M1. Campos opcionais de engines futuras foram adiados conforme ADR 0003. As Actions oficiais tiveram SHAs confirmados por `git ls-remote`. actionlint foi instalado por Go com versão fixa e checksum database; sua integração ShellCheck está desativada explicitamente. Metadados das dependências diretas constam em `dependencies.json`.

Não houve teste contra terceiros, credenciais reais, infraestrutura, deploy, scanner, release ou alteração administrativa de rulesets. Ferramentas context-mode não estavam expostas; saídas foram limitadas e artefatos gravados em arquivos.

## Próximos passos

A instalação limpa M0 foi verificada no clone `/private/tmp/secforge-m0-clean`, sem reutilizar `.venv` do desenvolvimento. O PR #1 foi mesclado. O usuário autorizou explicitamente o próximo milestone (M1). M2–M4 permanecem fora do escopo atual. Rulesets/revisão CODEOWNERS continuam dependendo de configuração administrativa.

## M1 — Motor local de segurança

- [x] Runner sem shell com ambiente mínimo, snapshot limitado, hash/versão verificados, timeout de grupo e limite de stdout.
- [x] Adaptadores Semgrep 1.145.0, Trivy filesystem 0.77.0 e Gitleaks 8.30.0 com fixtures reais sanitizadas.
- [x] Redação por allowlist, fingerprints determinísticos sem segredo, deduplicação e publicação JSON/Markdown.
- [x] YAML seguro, política default empacotada, gate determinístico e exceções precisas não expiradas.
- [x] CLI scan/normalize/gate/report e códigos 0/1/2/3 documentados.
- [x] ADRs 0004/0005, cobertura real/limites, configuração e modelo de ameaças atualizados.
- [x] 98 testes passaram; cobertura total 96,77%; gate, adaptadores e CLI com 100% na suíte. Ruff, formatação, mypy, schemas, actionlint e zizmor passaram.
- [x] Build local wheel/sdist concluído; os cinco assets centrais estão presentes no wheel.
- [x] Evidências end-to-end reais canônicas em `docs/evidence/`: caso vulnerável reprovado (1 SAST, 43 SCA, 1 segredo; exit 1), caso final limpo sem findings aprovado (exit 0), scanner obrigatório ausente incompleto (exit 3).
- [x] Valores sintéticos de segredo não aparecem em stdout/stderr publicados, JSON ou Markdown. Nenhum alvo de terceiros foi analisado.
- [x] Clone limpo M1 (`/private/tmp/secforge-m1-clean`): instalação travada, ajuda, política, 98 testes e comparação de schemas passaram.
- [x] [CI do PR #2](https://github.com/Cosmess/secforge-pipelines/actions/runs/49362037964) aprovado em Linux para `fc71bc7`, incluindo todos os checks de qualidade.

Critérios técnicos M1 atendidos. O [PR #2](https://github.com/Cosmess/secforge-pipelines/pull/2) segue o fluxo autorizado de merge após checks. Esta atualização apenas registra evidências; sua execução de CI também deve passar antes de mesclar.

Notas de execução: Semgrep precisou de Pydantic 2.11.7 em ambiente separado; lock com hashes reproduz a resolução testada. As versões Trivy inicialmente consultadas não estavam disponíveis no serviço de releases; foi adotada somente a versão real confirmada 0.77.0. Downloads Trivy/Gitleaks passaram pela comparação com checksums oficiais antes de executar. Uma tentativa de build sem acesso ao cache do uv falhou por permissão; repetida com acesso autorizado, concluiu. Resultados acima referem-se a execuções reais, não foram inferidos da cobertura.

Limites M1: regra SAST inicial restrita a exec/Python, SCA realmente exercitada com requirements Python e Gitleaks sem histórico Git. Import offline não aprova execução. Não há baseline ativo, workflows reutilizáveis, container/IaC, quatro demos de linguagem ou release de MVP. A revisão de confiança do operador e proteção da política continua necessária.

Próximo milestone: M2 (bootstrap confiável, workflows reutilizáveis, agregação de artifacts e quatro demos de linguagem). Não iniciar M2 sem nova autorização. O estado de merge definitivo pode ser consultado no PR #2.
