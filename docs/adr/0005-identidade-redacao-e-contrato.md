# ADR 0005 — Identidade dos findings, redação e evolução v1

Data: 14/12/2026. Estado: aceita para M1.

Decisão: construir findings por allowlist, substituindo mensagens, snippets e recomendações livres por textos fixos. Nunca publicar Secret, Match, tokens, identidade pessoal, stdout/stderr bruto ou metadata arbitrária. Gitleaks executa adicionalmente com redação de 100%. O Markdown contém apenas contagens e status do contrato validado, sem interpolar texto do scanner.

Identidade determinística v1: SAST usa scanner/regra/path e digest da expressão semântica fornecida pelo Semgrep, com ordinal entre ocorrências iguais; SCA usa scanner/advisory/path/pacote/versão; segredos usam scanner/regra/path e ordinal da ocorrência no arquivo. Nunca usar valor ou hash simples do segredo. Ordenação por localização estabelece ordinais; linha não integra o fingerprint. Remover duplicatas da mesma ocorrência antes da atribuição. Ferramentas distintas preservam identidade separada.

Limite explícito: inserir uma ocorrência idêntica antes das demais pode deslocar ordinais. O fingerprint não é identidade universal de código nem prova de explotabilidade. Uma nova estratégia incompatível exigirá nova versão; não criar baseline automático no M1. Modo baseline é evolução futura: fonte protegida, identidade estável, distinção entre novo/existente e histórico preservado. Contratos atuais recusam campos baseline desconhecidos e testes cobrem tentativa de introduzir baseline para contornar o gate.

O relatório v1 ganha campos opcionais allowlisted em scanners: engine, binary_digest e rules_digest. A versão registrada é a versão esperada, confirmada somente quando o processo conclui; campos de integridade também podem representar o artefato esperado em uma tentativa que falhou. Paths relativos passam a aceitar arquivos ocultos como `.env`, mantendo traversal/absolutos proibidos. As fixtures e schemas foram atualizados, sem remover campos anteriores. Validadores v1 antigos que recusam propriedades novas precisam atualização coordenada; ainda não existe release de contrato consumida pelo projeto 02. Fixar schema e core juntos até a primeira release.

`gate` reavalia o status e exige digest de política correspondente, contagens coerentes, scanners únicos e fingerprints sem duplicatas. Todos os findings ativos entram nos limiares. Segredos possuem bloqueio independente do limiar; exceções precisas, confiáveis e não expiradas podem ser aplicadas. Não aceita wildcard. Não infere autenticidade de IDs de origem.
