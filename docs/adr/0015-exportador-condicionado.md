# ADR 0015 — Exportador ao projeto 02 (F16) permanece condicionado

Data: 15/12/2026. Estado: aceita; **sem implementação**, por decisão explícita do plano.

O `codex.md` condiciona o exportador HTTP opcional (F16) a um contrato de ingestão e autenticação do projeto 02 (`devsecops-security-platform`) e proíbe torná-lo obrigatório. Em 15/12/2026 esse projeto não existe na máquina de desenvolvimento nem na conta GitHub do mantenedor (repositórios públicos e privados listados), logo não há endpoint, esquema de autenticação, política de versões nem requisitos de idempotência. Implementar um cliente agora exigiria inventar o servidor, o que o plano e o `AGENTS.md` proíbem (contratos não definidos, credenciais fictícias).

O que já existe e permanece estável para o futuro consumidor: `security-report/v1` (JSON Schema e fixtures versionados), IDs imutáveis (`report_id` UUID), `source` com repositório, commit e execução do GitHub, fingerprints determinísticos sem valor de segredo, redação aplicada antes da publicação e proveniência assinada de distribuições (ADR 0012). O servidor deverá autenticar a origem e não confiar nos campos do relatório por si só.

Condições para implementar (cada uma exige decisão do projeto 02): endpoint e versão da API; autenticação (por exemplo OIDC do GitHub Actions validado no servidor, sem segredo de longa duração no repositório); idempotência por `report_id`; limites de tamanho; política de retentativa e de falha (o exportador nunca altera o resultado do gate nem o transforma em sucesso); lista de campos permitidos; e ADR próprio no core com testes contra um servidor de contrato. Até lá, o gate, o SARIF e os artifacts continuam sendo a saída suportada.
