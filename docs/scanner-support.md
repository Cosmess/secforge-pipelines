# Cobertura inicial e limitações — M1

## Release v0.1.0 / M3

Trivy 0.77.0 também cobre container (`image`, digest obrigatório, namespaces allowlisted, linux/amd64, limite 500 MB) e IaC (`config`, checks embutidos sem atualização móvel). Dockerfiles seguros e vulneráveis foram exercitados sem build. A imagem pública de referência por digest produziu findings reais e é controle positivo, não recomendação de uso. O digest analisado é registrado no scanner canônico.

Container/IaC são opt-in, obrigatórios quando habilitados; erro, ausência de alvo/check ou cancelamento não aprova. Não há Docker socket, execução de imagem ou Terraform apply. A cobertura IaC demonstrada é Dockerfile; não se declara cobertura validada de todos os provedores/formatos suportados pelo Trivy. Essas entradas complementam as tabelas e o histórico M1/M2 abaixo.

## Evolução M2 validada

Semgrep agora inclui padrões mínimos de exec/Python, eval/JavaScript-TypeScript, Runtime.exec/Java e Process.Start/C#. Trivy foi exercitado com requirements, package-lock, pom.xml e packages.config; Gitleaks analisou os quatro diretórios. Todos os exemplos tiveram zero findings na execução registrada em `docs/evidence/m2-summary.json`. Isso não comprova cobertura completa dos ecossistemas, de todos os formatos de manifest ou de OWASP. Não houve build/restore de dependências.

As limitações e o histórico abaixo referem-se à primeira integração M1. M2 mantém Gitleaks sem histórico Git, não adiciona container/IaC e não autoriza ausência de alvos como PASS. As regras são um conjunto pequeno de laboratório, não uma política SAST abrangente para produção.

| Scanner | Versão testada | Cobertura implementada | Limitações |
|---|---|---|---|
| Semgrep CE | 1.145.0 | Regra central Python de execução dinâmica `exec` | Conjunto mínimo revisável; não representa cobertura completa de Python/OWASP. Sem regra para outras linguagens nesta etapa |
| Trivy filesystem | 0.77.0 | SCA estática de manifests/lockfiles reconhecidos pelo Trivy | Testado realmente com requirements Python; demais ecossistemas precisam evidência M2; base pública pode mudar |
| Gitleaks | 8.30.0 | Diretório com regras padrão da versão, configuração central e redação | Não examina histórico Git no M1; cobertura depende das regras e dos arquivos suportados |

Nenhum build/restore/install de dependência do consumidor. Sem regra/alvo SAST ou sem manifest SCA reconhecido, a execução é incompleta; nunca inferir cobertura inexistente a partir de array vazio. Não há container, IaC, DAST, SARIF ou exemplos nas quatro linguagens nesta entrega.

`tests/fixtures/scanners/` contém saídas reais de execução em laboratório próprio: `exec(value)`, dependência `Django==2.2.0` e chave AWS deliberadamente sintética (sem conta associada). Gitleaks já produziu `REDACTED`; a fixture descarta Match e campos pessoais. Semgrep conserva somente estrutura necessária e expressão sintética. Trivy conserva três dos 43 advisories observados e omite descrições/URLs/metadata; todas as informações foram selecionadas da saída real, sem inventar findings.

As evidências completas **canônicas** de execução da CLI estão em `docs/evidence/`, com IDs, status e digests reais. Não incluem saídas brutas. O caso final limpo usa `idna==3.22` e teve zero findings. Uma tentativa anterior com `idna==3.11` teve um finding abaixo dos limiares e foi corretamente aprovada; não foi tratada como evidência de zero findings. Outra tentativa com Django recebeu findings acima dos limiares e foi reprovada. O resultado limpo é específico à base consultada naquela execução, não uma recomendação de versão nem garantia permanente.

Na v0.1.0, IaC é explicitamente restrito a Dockerfile (--misconfig-scanners=dockerfile), o formato exercitado nos controles. Outros formatos só serão habilitados com testes e revisão próprios. Em tentativas de container que falharam antes da análise, image_digest registra o alvo solicitado e não comprova conclusão.
