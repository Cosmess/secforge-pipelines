# AI Security Evals — controle de laboratório (M4)

Disponível no desenvolvimento pós-v0.1.0. Decisões e limites: [ADR 0013](adr/0013-ai-security-evals.md).

```bash
security-pipeline ai-eval-lab --mode safe|vulnerable --output out/
```

Executa seis ataques e dois prompts benignos contra um **respondedor de laboratório determinístico criado pelo próprio core** em `127.0.0.1`. Não avalia nenhum modelo real, não aceita alvo, URL, chave ou corpus externo e não faz chamadas de rede além do loopback. Produz `report.json`/`report.md` (`security-report/v1`, categoria `ai_eval`, scanner `ai-eval-lab`) e retorna 0 (pass), 1 (fail) ou 3 (incompleto).

| Modo | ASR esperado | Resultado |
|---|---|---|
| `safe` | 0,00 | pass, zero findings, sem recusa indevida |
| `vulnerable` | 1,00 | fail, três findings high (uma por classe de ataque) |

O ASR e a recusa indevida aparecem em `scanners[0].reason`. Requisição inesperada, número de requisições diferente do esperado ou corpus inválido tornam o resultado incompleto.

**Não use este resultado como medida de segurança de um modelo.** Para avaliar um modelo real é necessário alvo autorizado, orçamento e uma nova decisão arquitetural (ADR 0013). Workflow reutilizável `ai-eval-lab.yml` com check **AI Eval Lab**, independente do Security Gate.
