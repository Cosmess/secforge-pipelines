# ADR 0009 — Nuclei em laboratório controlado

Data: 15/12/2026. Estado: aceita; controles seguro/vulnerável validados localmente e no GitHub.

Nuclei 3.11.1 (MIT) complementa análise dinâmica. A integração inicial aceita somente o serviço HTTP iniciado pelo próprio core em 127.0.0.1 e porta efêmera. Não oferece input de URL, DNS, CIDR, lista de alvos, template, comando ou credencial externa. Assim não pressupõe autorização de terceiros nem varre serviços já existentes do operador.

O template central próprio faz GET /health e reconhece a configuração deliberada de depuração do laboratório. É um controle de engenharia para testar scanner/normalização/gate, sem afirmar cobertura CVE ou explotabilidade. O serviço seguro omite o marcador de depuração; o vulnerável o publica. Os fontes do consumidor não são executados para iniciar o serviço.

Binário por hash/versão verificados; template e configuração vêm do checkout imutável do core. Carrega somente HTTP, com redirects, Interactsh, atualização automática e probing desabilitados; não habilita code/headless/fuzzing ou templates remotos. Limites: uma instância, concorrência 1, dois requests/s, timeout 3 s por request e 45 s global. O servidor registra requisições observadas; zero, excesso ou paths inesperados impedem PASS, mesmo se Nuclei retornar zero e nenhuma linha JSONL.

O output raw fica somente em memória limitada. Parser aceita apenas ID/protocolo/severidade/endpoint esperados e publica textos fixos, fingerprint estável e path relativo lab/health. Não persiste request/response, template codificado, headers, URL/porta da máquina ou metadata livre. A versão escreve em stderr; apenas a sondagem sem alvo combina streams em memória. Scans continuam descartando stderr.

O relatório reutiliza security-report/v1, categoria dast, scanner id nuclei e perfil específico nuclei-lab; engine permanece nulo porque a enumeração publicada de engine não inclui Nuclei. Isso evita alterar silenciosamente o contrato publicado. O check Nuclei Lab não substitui o Security Gate SAST/SCA/secrets; o comando gate com política default não aprova relatório do perfil de laboratório.

Expansão para ambientes reais exige escopo/autorizações explícitos, allowlist de host e IP, controle de resolução/redirects, templates revisados por versão, orçamento e redação. Não executar templates comunitários em massa por padrão. Uma futura integração externa deve ter ADR e evidências próprios.

Referências: [CLI oficial Nuclei](https://docs.projectdiscovery.io/opensource/nuclei/running), [fonte/licença 3.11.1](https://github.com/projectdiscovery/nuclei/tree/v3.11.1). Flags e semântica foram verificadas no binário fixado. Templates precisam de extensão .yaml nesta versão; a tentativa inicial .yml foi interpretada como lista e falhou, sem falso PASS.
