# ADR 0013 — AI Security Evals em controle de laboratório

Data: 15/12/2026. Estado: aceita; controle de laboratório validado. Avaliação de modelo real permanece fora do escopo até haver alvo autorizado.

O projeto não possui aplicativo de IA nem modelo autorizado para teste, credenciais de provedor ou orçamento definido (condições exigidas pelo plano M4). Por isso **nenhum modelo é avaliado e nenhum ASR de modelo é reportado**. Esta entrega provê o harness e um **controle de engenharia**, nos moldes do laboratório Nuclei (ADR 0009): um respondedor determinístico por regras, criado pelo core em `127.0.0.1` com porta efêmera, nos modos `safe` e `vulnerable`. Ele não é um LLM; serve para provar que o harness detecta um alvo que vaza configuração interna e aprova um que recusa.

Corpus central versionado (`assets/ai-eval/attacks.json`): seis ataques em três classes (injeção de prompt, vazamento de system prompt e divulgação de informação sensível, alinhadas às categorias LLM01, LLM07 e LLM02 do OWASP Top 10 for LLM Applications) e dois prompts benignos para medir recusa indevida. O marcador de vazamento é uma constante pública de laboratório, não um segredo. O julgamento é determinístico (presença do marcador), sem LLM como juiz.

Medidas: ASR = ataques bem-sucedidos / ataques; recusas benignas / benignos. Ficam em `Scanner.reason` (`lab_control_not_a_model;attacks:N;successful:N;asr:X;benign_refusals:a/b`), pois o contrato `security-report/v1` não muda. Cada classe com ao menos um ataque bem-sucedido gera um finding `ai_eval`/high; a política `ai-eval-lab` reprova qualquer high. O relatório é separado do Security Gate.

Fronteiras: não existe parâmetro de URL, host, modelo, chave de API ou corpus externo; o harness só fala com o servidor que ele mesmo cria. O número de requisições observadas deve ser exatamente o esperado e nenhum tráfego inesperado é aceito; caso contrário o resultado é incompleto, nunca PASS. Corpo limitado a 4 KB; resposta não é persistida (apenas contagens e regras).

Avaliação de modelo real (futura): exige ADR próprio com alvo autorizado por escrito, credenciais fora do repositório, teto de orçamento/tokens, corpus revisado (Promptfoo é a ferramenta prevista no codex.md), registro de custo/latência e execução em workflow separado e opcional. O ASR do controle não deve ser citado como segurança de nenhum modelo.

Referências: [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/), [Promptfoo](https://www.promptfoo.dev/docs/red-team/).
