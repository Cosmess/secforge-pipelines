# Instruções permanentes

- Leia integralmente `codex.md`, os ADRs e `docs/progress.md` antes de alterar o projeto.
- Implemente somente o milestone autorizado; não avance sem os critérios de aceite atuais.
- Priorize segurança, simplicidade, tipagem, testes e contratos versionados.
- Código e identificadores em inglês; comentários, documentação, commits e PRs em português.
- Use Conventional Commits em português, branch própria e PR para `main`. Não adicione coautoria automática.
- Mescle PRs do escopo aprovado após verificar os checks e resolver bloqueios, sem solicitar confirmação adicional. Não contorne proteções do GitHub nem amplie o milestone.
- Use títulos de PR no formato Conventional Commits. Descrições devem apresentar problema, implementação, validação e limitações em linguagem técnica profissional, sem referências à conversa, à IA ou a autorizações pessoais.
- Preserve trabalho existente. Registre decisões estruturais em ADRs e evidências reais em `docs/progress.md`.
- Não crie scanners fictícios nem converta falhas em sucesso. Validação de contrato não aprova segurança.
- Não use credenciais reais, produção ou alvos não autorizados. Não execute dependências de consumidores.
- Fixe versões e integridade; consulte documentação e licenças oficiais antes de adotar componentes.
- Execute Ruff, mypy, pytest, validação dos schemas e dos workflows antes de concluir.
- Mantenha fronteiras futuras entre execução, adaptação, normalização, políticas e publicação.
- Se ferramentas context-mode estiverem disponíveis, processe dados nelas e limite a saída ao necessário.
