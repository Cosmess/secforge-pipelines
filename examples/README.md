# Exemplos de análise estática

Os diretórios são laboratórios mínimos de fontes e manifests, sem servidores implantados. Não exigem builds, restore ou execução de dependências para a análise. Não representam implementações completas de APIs.

| Diretório | Linguagem | Manifest analisado |
|---|---|---|
| python-api | Python | requirements.txt, idna 3.22 |
| nodejs-api | JavaScript | package-lock.json, is-number 7.0.0 |
| java-api | Java | pom.xml, slf4j-api 2.0.17 |
| dotnet-api | C# | packages.config, Newtonsoft.Json 13.0.3 |
| known-failure | Python | Controle positivo com exec deliberado; nunca executar |

As dependências são declaradas somente para exercitar parsing SCA. Ausência de findings na base consultada não torna essas versões recomendadas nem garante segurança futura. A regra SAST cobre apenas um padrão mínimo por linguagem.

`github-consumer/security.yml` contém uma chamada central com SHA completo. Consulte `docs/github-integration.md` antes de configurar o consumidor e as rulesets.
