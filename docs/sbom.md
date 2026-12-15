# Inventário SBOM — primeiro incremento M4

Disponível no desenvolvimento pós-v0.1.0; não altera os assets imutáveis da primeira release.

O comando `security-pipeline sbom` e o workflow reutilizável `sbom.yml` geram inventário CycloneDX JSON 1.6 com Syft 1.57.2 (Apache-2.0), executável externo fixado por hash. O core é recuperado em checkout separado por SHA. O snapshot preserva limites e rejeição de symlinks do pipeline, sem builds, restore ou execução de dependências.

CLI: informe `--repo`, `--binary` (Syft absoluto confiável), `--binary-sha256` (`sha256:` mais 64 hexadecimais) e `--output` fora do consumidor. O operador verifica o fornecedor e gera o digest antes da chamada. A configuração central desliga busca de versão, enriquecimento remoto e consulta de licenças por rede; inputs do consumidor não escolhem comandos ou configurações.

O workflow usa `contents: read`, sem secrets herdados, publica somente o inventário sanitizado e seu status/digest, retidos por sete dias. É opcional e tem check próprio; não substitui nem altera o Security Gate de vulnerabilidades. A geração concluída retorna 0 com `scope: inventory_only`. Erros retornam 2; ausência de pacotes suportados retorna `not_applicable` e código 3, sem produzir SBOM vazio aprovado.

Saída contém somente tipo/nome/versão/PURL, referências determinísticas e identificação da ferramenta. Não publica autores, evidências, arquivo/conteúdo bruto, paths da máquina ou metadata arbitrária. A primeira versão não declara grafo transitivo completo, licenças inferidas nem ausência de vulnerabilidades. Package URLs com qualificadores ou formatos ainda não exercitados são recusados conservadoramente.

Testes reais locais: requirements Python (idna), package-lock Node.js (is-number e o projeto) e pom Java (slf4j-api e o projeto). O catálogo utilizado não identificou pacotes no exemplo .NET/packages.config; isso é não aplicabilidade, não aprovação vazia. A cobertura SCA Trivy do exemplo .NET permanece independente.

[Demo real no GitHub](https://github.com/Cosmess/secforge-pipelines/actions/runs/49534844510): dois componentes Node.js, output validado contra os schemas oficiais vendorizados por commit. Evidências em `docs/evidence/m4-sbom-*.json`. Uma SBOM é inventário; avaliação de vulnerabilidades continua nos scanners e políticas existentes.
