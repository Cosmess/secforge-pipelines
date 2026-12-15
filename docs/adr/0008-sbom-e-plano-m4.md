# ADR 0008 — SBOM e incrementos do M4

Data: 15/12/2026. Estado: em validação do primeiro incremento.

M4 será entregue uma capacidade por PR: SBOM; SARIF opcional; Nuclei restrito a laboratório; DAST baseline autorizado; assinatura/proveniência; políticas Kubernetes; avaliações de IA. O exportador HTTP continua condicionado a contrato de ingestão/autenticação do projeto 02, conforme a especificação. Não fabricar backend, credenciais ou métricas de modelos ausentes.

SBOM adota Syft 1.57.2 (Apache-2.0), binários por hash de release verificado, análise somente de diretório com snapshot limitado e sem executar dependências. O inventário sanitizado usa CycloneDX JSON 1.6 e é validado contra schemas oficiais vendorizados por commit, com licença preservada. Não modifica o contrato security-report/v1 nem transforma inventário em finding ou aprovação do gate.

Configuração central explícita desliga consulta de versão, enriquecimento remoto, acesso remoto a licenças e busca em arquivos compactados. Ambiente mínimo, HOME temporário, stdout limitado, timeout e integridade/versão verificados reutilizam os controles do core. Não há binário/argumentos/configuração fornecidos pelo PR para decidir comportamento do scanner.

Publicação por allowlist: tipo/nome/versão/PURL de componentes de software e referências determinísticas. Metadados livres, autores, evidências, arquivos, trechos de conteúdo, paths da máquina e URLs externas não são publicados. O documento recebe UUID próprio. A primeira versão é inventário de componentes, sem declarar grafo transitivo completo, licenças inferidas ou ausência de vulnerabilidades. Pacotes de identidades incompatíveis permanecem distintos.

Evidências locais: Python requirements, Node package-lock e Java pom produziram componentes reais. O exemplo .NET/packages.config não produziu pacotes suportados pelo catálogo Syft usado: retorna not_applicable/3, sem inventário vazio aprovado. Isso não reduz a cobertura SCA Trivy já exercitada no M2/M3. SBOM permanece opcional e tem check próprio; se exigido administrativamente, erro ou não aplicabilidade não satisfazem success.

Nuclei será opcional, com versão/hash e templates centrais revisados, somente HTTP local de laboratório inicialmente, sem templates remotos, code/headless/fuzzing, Interactsh ou redirects fora do escopo. Não executar varreduras contra produção/terceiros. Uma integração DAST complementar não substitui SAST/SCA/secrets.

Referências: [Syft](https://oss.anchore.com/docs/guides/sbom/), [licença Syft](https://github.com/anchore/syft/blob/v1.57.2/LICENSE), [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/), [execução Nuclei](https://docs.projectdiscovery.io/opensource/nuclei/running).
