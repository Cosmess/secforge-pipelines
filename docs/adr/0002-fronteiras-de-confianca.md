# ADR 0002 — Fronteiras de confiança

Data: 14/12/2026. Estado: aceita.

Contexto: código de PR e artifacts são entradas não confiáveis. Um reusable workflow faz checkout do chamador por padrão.

Decisão: M0 possui somente CI de qualidade em runner hospedado efêmero, token `contents: read`, sem credenciais persistidas, segredos ou deploy e com timeout. Não usar `pull_request_target`. CODEOWNERS aponta para o proprietário; aplicação de revisão depende de rulesets administrados no GitHub.

Para M2, core, política e regras deverão vir de segundo checkout fixado por SHA ou pacote com integridade verificada; código consumidor ficará em diretório separado. Artifacts nunca serão executados nem serão fonte suficiente para promover operações privilegiadas. Falha de controle obrigatório deverá impedir aprovação.

Consequências: este CI valida a contribuição, não estabelece um gate organizacional inviolável. Rulesets não foram alterados automaticamente. Scanners, secrets e permissões adicionais exigirão revisão explícita no milestone correspondente.

Referências: [segurança no GitHub Actions](https://docs.github.com/en/actions/reference/security/secure-use), [reusable workflows](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows).
