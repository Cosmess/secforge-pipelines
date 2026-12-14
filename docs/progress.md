# Progresso do projeto

Data de referência: 14/12/2026, America/Sao_Paulo. Escopo autorizado: exclusivamente M0.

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

A instalação limpa foi verificada no clone `/private/tmp/secforge-m0-clean`, sem reutilizar `.venv` do desenvolvimento. Mesclar o PR M0 após verificar os checks; configurar rulesets e revisão CODEOWNERS no GitHub. M1 exige autorização de escopo, pois a solicitação inicial limita a implementação ao M0; dispensa de aceite de PR não altera esse limite. M1–M4 não iniciados.
