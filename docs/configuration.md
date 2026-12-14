# Configuração local M1

Para workflows reutilizáveis e artifacts do M2, consulte `github-integration.md`. A CLI local descrita abaixo permanece disponível; no GitHub, o core e a política são recuperados por segundo checkout fixado e os relatórios de scanner são agregados somente pelos IDs dos produtores na mesma chamada.

A política default autoritativa está empacotada em `security_pipeline/assets/default.yml`; `policies/default.yml` é a cópia visível versionada, cuja igualdade é verificada por teste. O consumidor não escolhe comandos ou desativa scanners obrigatórios. Perfil permitido: somente `default`.

Para exceções, um operador confiável pode publicar política em caminho externo ao consumidor e usar `scan --policy`. Deve revisar aprovação, responsável, ticket, fingerprint exato e expiração UTC antes de publicar. O core verifica estrutura, fingerprint, associação com política e validade temporal; não consulta GitHub nem valida pessoalmente o nome do revisor. A mesma política deve ser fornecida ao `gate`. Não usar política proveniente de PR consumidor para decidir sua aprovação.

`--toolchain` recebe JSON com chaves semgrep/sca/gitleaks. Cada entrada contém `path` absoluto do executável e `sha256` no formato `sha256:` mais 64 hexadecimais. O operador prepara esse manifesto após validar o fornecedor. O runner não executa binário situado sob `--repo`, compara o digest e confirma a versão. A integridade do ambiente completo Semgrep precisa ser protegida pelo operador, além do launcher.

Os caminhos de saída de `scan` devem ficar fora do consumidor; o core não grava reports no código que está analisando. A política, regras e toolchain são insumos de confiança da CLI local. O tratamento de um PR remoto exige o bootstrap isolado do M2; não presumir que rodar este core a partir do próprio PR seja um controle organizacional confiável.

Exit codes: 0 aprovação (ou validação/exportação estrutural bem-sucedida); 1 política reprovada; 2 entrada/erro operacional; 3 scanner obrigatório incompleto. Falhas operacionais anteriores ao início dos scanners retornam erro estruturado; quando há execução de scanners, falhas individuais são registradas no relatório canônico antes de retornar 3. O gate tem precedência incomplete sobre findings quando controles obrigatórios não concluíram.

Limites atuais: POSIX, 120 s por scanner por padrão, máximo 300 s, 8 MiB de stdout, JSON/política importados até 2 MiB, 10 mil arquivos, 2 MiB por arquivo e 32 MiB de snapshot. Repositório com symlinks, arquivos especiais, caminho incompatível ou arquivos fora desses limites é rejeitado. Não herda tokens do terminal. Trivy usa base pública e `--offline-scan` para não resolver dependências por APIs; isso não impede download da base.
