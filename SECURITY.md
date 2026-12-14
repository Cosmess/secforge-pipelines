# Segurança

Não publique segredos ou detalhes exploráveis em issues. Use a opção de comunicação privada de vulnerabilidades na aba Security do GitHub, se habilitada; caso indisponível, solicite um canal privado ao mantenedor sem incluir dados sensíveis.

O MVP v0.1.0 executa scanners localmente e no GitHub e avalia políticas, sem garantir ausência de vulnerabilidades. A adoção como gate exige regras revisadas para o contexto e proteção administrativa do chamador/checks; a cobertura inicial é limitada aos casos documentados. Relatórios podem conter dados não confiáveis; não execute seu conteúdo nem trate status recebido como decisão autenticada.

Teste somente repositórios e ambientes autorizados. Use dados sintéticos. Nunca envie credenciais reais. Riscos e controles estão em `docs/threat-model.md`.
