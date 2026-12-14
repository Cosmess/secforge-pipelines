# ADR 0006 — Bootstrap e agregação de artifacts no M2

Data: 14/12/2026. Estado: aceita; validada por execuções reais no GitHub.

O workflow reutilizável separa checkout do consumidor e checkout central fixado por SHA completo. Instalação de dependências, scripts, regras e política vêm exclusivamente do core. Os scanners usam runners hospedados efêmeros distintos, `contents: read`, sem credenciais persistidas, herança de secrets, cache compartilhado ou execução de scripts do consumidor.

Artifacts contêm apenas `report.json` normalizado/redigido, retidos por sete dias. Upload v4 gera IDs imutáveis: o gate baixa os três IDs produzidos pelos jobs desta chamada, sem buscar por nome, run externo ou branch. Não executa artifacts. Valida tamanho, schema, identidade do scanner/engine/versão, digest das regras/política e origem (repositório, SHA, run e tentativa). O status de gate recebido é ignorado. Também exige resultado `success` dos três produtores; artifacts aparentemente limpos de jobs com falha, cancelados ou ignorados não aprovam.

O check final `Security Gate` executa com `always()`, publica JSON/Markdown e permanece reprovado em erro/incompletude. Um cancelamento do workflow pode cancelar o próprio gate; nesse caso o check não tem conclusão success e deve ser exigido por ruleset. Nenhum job privilegiado promove artifacts de PR. Campos de origem são correlação, não autenticação independente: a garantia vem do workflow confiável e dos IDs produzidos nesta chamada. Alterar o chamador continua sendo possível para mantenedores; exigir o workflow/check e revisar alterações é responsabilidade administrativa.

Inputs são tipados, usados por env/argumentos sem interpolação em shell e validados pelo core. Caminhos ficam sob o consumidor, perfil é allowlisted e flags não podem dispensar scanners obrigatórios com PASS. Container/IaC permanecem indisponíveis. O nome/prefixo de artifact é limitado para evitar colisões acidentais entre chamadas.

As Actions checkout, setup-python, upload-artifact e download-artifact são oficiais, MIT, fixadas por SHAs verificados. Scanners Linux usam URLs e hashes de release versionados em `tools/scanners-linux.json`; arquivos são limitados e somente o membro regular esperado é extraído após validação. Semgrep é instalado por lock com hashes. Não há release dinâmica/latest nem execução de código recuperado do consumidor.

Referências: [workflows reutilizáveis](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows), [upload-artifact v4.6.2](https://github.com/actions/upload-artifact/tree/v4.6.2), [download-artifact v4.3.0](https://github.com/actions/download-artifact/tree/v4.3.0).
