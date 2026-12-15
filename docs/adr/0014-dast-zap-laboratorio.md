# ADR 0014 — DAST baseline com OWASP ZAP em laboratório

Data: 15/12/2026. Estado: aceita; saída real do ZAP capturada no GitHub e controles seguro/vulnerável validados remotamente.

OWASP ZAP 2.17.1 (Apache-2.0) complementa o Nuclei (ADR 0009) com um **baseline passivo**: spider limitado e regras passivas, sem varredura ativa. Escopo único: o serviço HTTP que o próprio core inicia em `127.0.0.1` com porta efêmera, nos modos `safe` e `vulnerable`. Não há parâmetro de URL, host, contexto, autenticação, plano ou add-on do consumidor, portanto nenhum alvo de terceiros é tocado. O plano de automação é central (`assets/zap-plan.yaml`): `passiveScan-config`, `spider` (1 min, profundidade 2), `passiveScan-wait` (2 min) e `report` JSON; não contém `activeScan`.

Instalação: o tarball oficial Linux (252 MB) é baixado em blocos com limite de 300 MB, verificado por SHA-256 e extraído somente se todos os membros forem arquivo/diretório relativos, dentro do destino, com limites de quantidade e tamanho. O JAR (`zap-2.17.1.jar`) é verificado por hash antes de cada execução. **Java vem da imagem do runner (17), verificado só por versão, não por hash**: é uma dependência confiada ao GitHub, não ao core. Execução com ambiente mínimo, diretório de trabalho do ZAP temporário (`-dir`), `-silent` (sem verificação de atualização ou requisições não solicitadas), timeout, `-Xmx768m` e saída limitada. O runner não bloqueia egress; `-silent` é a mitigação documentada, não uma garantia de rede isolada.

Controles contra falso PASS: exige a mensagem "Automation plan succeeded", exit 0, ao menos uma requisição a `/`, no máximo 100 requisições e nenhum caminho fora de `/`, `/page`, `/robots.txt`, `/sitemap.xml`. Relatório ZAP acima de 4 MB, estrutura inesperada, site diferente do alvo, `pluginid`/`riskcode` inválidos ou URI fora do alvo falham a execução. Zero alertas só é PASS quando houve tráfego observado.

Contrato: `security-report/v1`, categoria `dast`, scanner `zap`, política `zap-lab` (medium ou acima reprova; low/info não bloqueiam), `engine` nulo e contrato inalterado. Título vem de catálogo central por `pluginid`; texto livre do ZAP (descrição, solução, evidência, request/response, `otherinfo`) nunca é publicado. Fingerprint por plugin e caminho relativo `lab/...`; porta e host não vazam. O check **ZAP Lab** é independente do Security Gate.

Calibração com saída real: a primeira execução do laboratório "seguro" gerou dois alertas medium reais (CSP sem `form-action`/`base-uri` e respostas 404 sem CSP). O servidor foi corrigido (CSP completa e cabeçalhos também nos 404) em vez de relaxar a política; a fixture dessa saída está em `tests/fixtures/zap/safe-before-fix-real.json`. O ZAP também registrou `insight.log.error` (2 erros no log) sem afetar o resultado.

Limites: laboratório próprio, não mede cobertura de aplicações reais, não faz varredura ativa, autenticação, AJAX spider nem API/OpenAPI. A lista de títulos conhecidos é pequena; plugins fora dela recebem título genérico. Alvos reais exigem ADR próprio com autorização escrita, allowlist de host/IP, regras de escopo e orçamento.

Referências: [ZAP Automation Framework](https://www.zaproxy.org/docs/automate/automation-framework/), [Report add-on](https://www.zaproxy.org/docs/desktop/addons/report-generation/), [release 2.17.1](https://github.com/zaproxy/zaproxy/releases/tag/v2.17.1).
