# DAST baseline com ZAP — M4

Disponível no desenvolvimento pós-v0.1.0. Decisões e limites: [ADR 0014](adr/0014-dast-zap-laboratorio.md).

```bash
security-pipeline zap-lab --binary /abs/zap-2.17.1.jar --binary-sha256 sha256:<hex> \
  --java /abs/java17 --mode safe|vulnerable --output out/
```

Executa o ZAP 2.17.1 em **baseline passivo** (spider limitado e regras passivas, sem varredura ativa) apenas contra o laboratório HTTP que o próprio core inicia em `127.0.0.1`. Não aceita URL, host, plano ou contexto externos. Produz `report.json`/`report.md` (`security-report/v1`, categoria `dast`, scanner `zap`) e retorna 0 (pass), 1 (fail) ou 3 (incompleto).

| Modo | Esperado |
|---|---|
| `safe` | todas as proteções de cabeçalho presentes: sem alertas medium ou acima, pass |
| `vulnerable` | sem CSP e anti-clickjacking, cookie sem HttpOnly/SameSite: fail (medium) |

Workflow reutilizável `zap-lab.yml` com check **ZAP Lab**, independente do Security Gate. O JAR vem do tarball oficial verificado por hash; o Java é o da imagem do runner, verificado por versão. Requer Java 17 ou 21.

**Não representa cobertura DAST de aplicações reais.** Não há varredura ativa nem autenticação, e findings de laboratório não atestam segurança alguma. Para alvos reais é preciso ADR próprio, autorização por escrito e allowlist.
