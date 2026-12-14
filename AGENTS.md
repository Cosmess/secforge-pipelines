# Instruções permanentes

- Leia integralmente `codex.md`, os ADRs e `docs/progress.md` antes de alterar o projeto.
- Implemente somente o milestone autorizado; não avance sem os critérios de aceite atuais.
- Priorize segurança, simplicidade, tipagem, testes e contratos versionados.
- Código e identificadores em inglês; comentários, documentação, commits e PRs em português.
- Use Conventional Commits em português, branch própria e PR para `main`. Não adicione coautoria automática.
- O usuário autoriza mesclar PRs dentro do escopo solicitado sem novo aceite pessoal, após verificar os checks e resolver bloqueios. Não contorne proteções do GitHub nem amplie o milestone autorizado.
- Preserve trabalho existente. Registre decisões estruturais em ADRs e evidências reais em `docs/progress.md`.
- Não crie scanners fictícios nem converta falhas em sucesso. Validação de contrato não aprova segurança.
- Não use credenciais reais, produção ou alvos não autorizados. Não execute dependências de consumidores.
- Fixe versões e integridade; consulte documentação e licenças oficiais antes de adotar componentes.
- Execute Ruff, mypy, pytest, validação dos schemas e dos workflows antes de concluir.
- Mantenha fronteiras futuras entre execução, adaptação, normalização, políticas e publicação.
- Se ferramentas context-mode estiverem disponíveis, processe dados nelas e limite a saída ao necessário.
