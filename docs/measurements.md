# Medições do M4 — falso positivo, falso negativo e latência

Gerado por `python scripts/measure_quality.py` a partir das evidências reais de `docs/evidence`; o resultado está em `docs/evidence/m4-measurements.json` e o teste `test_measurements_are_current` falha se ele ficar desatualizado.

## O que é medido

Cada caso tem rótulo conhecido **por construção do laboratório** (alvo seguro, alvo vulnerável ou execução incompleta) e é comparado com a decisão real do gate:

| Resultado | Casos |
|---|---:|
| Verdadeiro positivo (vulnerável reprovado) | 8 |
| Verdadeiro negativo (seguro aprovado) | 10 |
| Falso positivo (seguro reprovado) | 0 |
| Falso negativo (vulnerável aprovado) | 0 |
| Execução incompleta aprovada | 0 |

No nível de regra, onde o laboratório define as regras esperadas: Kubernetes vulnerável 7 de 7 regras detectadas, sem regra inesperada; Nuclei vulnerável 1 de 1; ZAP vulnerável 5 de 5 plugins esperados, sem inesperado; controle de IA vulnerável 3 de 3 classes.

Latência por scanner (ms, execuções concluídas em runners GitHub): Semgrep mediana 3845, Trivy SCA 5694, Gitleaks 598, IaC 718, container 5991 (1 amostra), Nuclei 853, Conftest 84, ZAP cerca de 32 s (2 amostras; inclui inicialização da JVM). Os números exatos e amostras estão no JSON.

## Como interpretar (limites)

- **Não é taxa de erro de produção.** Os alvos foram construídos para acionar ou não os scanners; a amostra é pequena (18 casos de gate, 4 de regra) e enviesada. Zero erros em laboratório não estima falso positivo ou negativo em código real.
- Falsos negativos de finding só são medidos onde a verdade é conhecida (Kubernetes e Nuclei). Para Semgrep, SCA e Gitleaks não há corpus rotulado de vulnerabilidades; cobertura SAST continua limitada às regras mínimas do projeto.
- Casos m1 foram executados localmente e ficam fora da latência; as demais execuções são de runners hospedados, com variação de rede e de carga.
- **Custo:** o projeto usa apenas ferramentas de código aberto e GitHub Actions em repositório público; não há custo medido em moeda nem consumo de tokens. A latência acima é a única medida de custo registrada. O ASR do controle de IA (0,00 seguro, 1,00 vulnerável) vale só para o respondedor de laboratório; ASR e custo por token de modelo real continuam sem medição, pois não há modelo avaliado.
