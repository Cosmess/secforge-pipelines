# Integração GitHub — M2

Copie `examples/github-consumer/security.yml` para `.github/workflows/security.yml` do consumidor. A referência usa SHA completo de um commit existente, sem tag móvel. Atualizações do core e das regras devem passar por PR revisado, com novas evidências. Não use `secrets: inherit` nem `pull_request_target` para analisar código de PR.

O workflow central faz segundo checkout de `Cosmess/secforge-pipelines` em `core/` com SHA fixado; o checkout padrão do chamador fica em `consumer/`. Nenhum script, dependência, configuração de scanner ou política do consumidor é executado para decidir o gate. `repo-path` só seleciona um subdiretório dentro desse checkout, com rejeição de traversal e symlinks fora da raiz.

Inputs: `language` auto/python/nodejs/java/dotnet, `profile` default, `repo-path` (default `.`), `artifact-prefix` (1–48 letras/dígitos/underscore/hífen) e `timeout` (0–300 s, exclusivo em zero). SAST/SCA/secret_scanning são obrigatórios pela política: solicitar false produz execução incompleta, nunca PASS. Container/IaC true é rejeitado porque essas capacidades pertencem ao M3. O prefixo deve ser único quando um chamador usa mais de uma instância no mesmo run. Linguagem é metadado validado de seleção; os scanners detectam os arquivos presentes, sem builds ou restores.

Cada scanner roda em runner Ubuntu 24.04 efêmero, token contents:read, sem credenciais de checkout persistidas ou segredos herdados. Os binários Linux são baixados de URLs fixas e verificados por SHA-256 antes de extrair somente o membro esperado. Semgrep usa ambiente Python separado e lock com hashes. Não há cache de artefatos executáveis entre fronteiras de confiança.

## Artifacts e check obrigatório

Artifacts por scanner contêm somente `report.json`, sem raw JSON, snippets ou valores de segredo. O gate baixa por IDs imutáveis retornados pelos próprios produtores nesta chamada. Valida schema/tamanho, scanner/versão/engine, regras, política e campos de correlação do run. Exige também success de cada produtor. O status de gate importado é descartado e recalculado; somente a origem proveniente dos jobs confiáveis da mesma chamada é utilizada.

O artifact final contém `report.json` e `report.md`, com retenção fixa de sete dias. O resumo Markdown é publicado no job summary. Status incomplete/error retorna código não zero; a falha de download/instalação/parsing impede aprovação. Cancelar um workflow pode cancelar o check final: cancelled/skipped nunca satisfaz a exigência de success do GitHub.

No chamador `security`, exija o check com nome completo observado no GitHub: `security / Security Gate / Security Gate`. O nome externo depende do ID/nome do job chamador; confira na primeira execução antes de configurar a ruleset. Exigir somente o check de qualidade deste repositório não substitui o gate do consumidor.

Configuração administrativa recomendada: proteger main, exigir PR/revisão CODEOWNERS, impedir bypass rotineiro e exigir o check/workflow central. Proteja mudanças no YAML chamador, arquivos de política e regras. Um mantenedor que possa remover o chamador ou fabricar outro check com mesmo nome pode contornar YAML isolado; regras organizacionais devem administrar essa fronteira. Nenhuma ruleset é alterada automaticamente pela biblioteca.

## Exemplos e escopo

`python-api`, `nodejs-api`, `java-api` e `dotnet-api` são fontes/manifests mínimos de laboratório, apesar dos nomes históricos; não são serviços HTTP implantáveis. Não executamos esses fontes nem instalamos suas dependências. O exemplo .NET usa packages.config (NuGet clássico/net48); não comprova cobertura de todos os formatos modernos do SDK .NET. Cada linguagem possui uma regra SAST mínima de execução dinâmica/processo. Essas regras não são uma coleção completa OWASP.

`known-failure` contém uma ocorrência deliberada de exec, somente para análise estática. Os workflows de controle negativo são ativados exclusivamente pela adição de `.github/m2-negative.trigger` em PR de laboratório. Um testa finding conhecido; outro desativa scanner obrigatório. Ambos devem reprovar. O marcador não faz parte da main. As demos seguras são executadas nos PRs normais do projeto.

O modo `normalize` do M1 continua sem atestar execução. A integração M2 não transforma qualquer JSON de terceiros em origem autenticada: depende do workflow fixado, IDs dos produtores e checks sem privilégios adicionais. Não existe assinatura, release ou promoção automática para deploy nesta etapa.
