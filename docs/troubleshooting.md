# Diagnóstico

| Sintoma | Causa possível | Ação |
|---|---|---|
| Código 1 / fail | Finding acima do limiar ou segredo ativo | Consultar JSON, corrigir o código/dependência/configuração; exceção somente em política confiável revisada |
| Código 2 / error | Caminho inválido, política ambígua, digest divergente ou opção não permitida | Conferir inputs/contrato e configuração central; não passar valores como comandos shell |
| Código 3 / incomplete | Scanner ausente, timeout, parser inválido ou capacidade sem alvo | Restaurar ferramenta/arquivo suportado e repetir; não converter o resultado em PASS |
| Imagem rejeitada | Tag móvel, namespace não permitido, tamanho excessivo ou digest inválido | Usar imagem revisada por digest, linux/amd64, até 500 MB; ampliar allowlist somente por mudança central revisada |
| IaC sem resultado | Nenhum arquivo/check reconhecido | Conferir formato suportado; Dockerfile de laboratório é o caso exercitado; ausência de alvo não aprova |
| Download da base falhou | Registry indisponível, rede ou limite | Corrigir acesso de leitura e repetir; não omitir scanner nem ignorar código de erro |
| Gate incompleto apesar de JSON limpo | Artifact ausente/adulterado ou produtor failed/cancelled/skipped | Verificar jobs/IDs da mesma chamada, origem, tentativa, regras e política |
| Check cancelado/ignorado | Cancelamento ou alteração do chamador | Reexecutar a revisão correta; ruleset deve exigir success do check final |
| Semgrep não inicia | Ambiente Python ou hash/versão diferentes | Recriar ambiente pelo lock com hashes; não misturar dependências do core e do Semgrep |
| Snapshot rejeitado | Symlink, arquivo especial, path ou tamanho fora dos limites | Remover o alvo não suportado ou ajustar escopo autorizado; não desabilitar o gate obrigatório |
| Release não publica | Imutabilidade desabilitada, tag existente ou build divergente | Corrigir a causa antes da publicação; nunca mover tag nem sobrescrever assets existentes |

Logs estruturados não incluem stdout/stderr bruto do scanner. Use report_id, scanner, status e duração para correlacionar a execução. Relatórios podem conter caminhos relativos e identificadores de regras/pacotes; trate artifacts conforme a visibilidade do repositório.

Na v0.1.0, IaC é explicitamente restrito a Dockerfile (--misconfig-scanners=dockerfile), o formato exercitado nos controles. Outros formatos só serão habilitados com testes e revisão próprios. Em tentativas de container que falharam antes da análise, image_digest registra o alvo solicitado e não comprova conclusão.

Reexecução: use a chamada completa do workflow de segurança. Repetir somente jobs com falha mistura artifacts de tentativas diferentes e é rejeitado pelo agregador. Nomes de artifacts incluem run_attempt para preservar evidências anteriores sem colisão ou sobrescrita.
