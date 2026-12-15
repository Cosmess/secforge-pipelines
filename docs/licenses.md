# Revisão de licenças — v0.1.0

Data: 14/12/2026. A licença Apache-2.0 existente do projeto foi preservada. O wheel/sdist contém o core e assets próprios, sem incorporar binários Semgrep/Trivy/Gitleaks nem dependências Python vendorizadas.

Metadados das dependências de runtime efetivamente instaladas estão em `runtime-licenses-v0.1.0.json`: Pydantic/Pydantic Core, PyYAML, annotated-types e typing-inspection usam MIT; typing-extensions usa PSF-2.0. As versões exatas e hashes transitivos estão no uv.lock. A instalação de dependências permanece separada da distribuição do core, preservando seus arquivos de licença próprios.

Scanners são executáveis externos: Semgrep CE 1.145.0 (LGPL-2.1), Trivy 0.77.0 (Apache-2.0) e Gitleaks 8.30.0 (MIT), conforme referências oficiais dos ADRs 0004/0007. As regras Semgrep do projeto são próprias; não foi copiada uma coleção comercial. Os checks IaC são embutidos na distribuição Trivy. Não há dependência obrigatória de licença paga.

Actions oficiais checkout/setup-python/upload-artifact/download-artifact usam MIT e estão fixadas por SHA. Ferramentas de qualidade e seus metadados constam em `dependencies.json`. O lock isolado do Semgrep preserva resolução/hashes das dependências da ferramenta; o projeto não as redistribui como código próprio.

Esta revisão documenta componentes adotados e forma de distribuição. Não é auditoria jurídica completa de todos os fornecedores, certificação de conformidade ou declaração de ausência de vulnerabilidades. Novas dependências, regras de terceiros ou redistribuição de binários exigem nova revisão antes de release.

# Revisão de licenças — v0.2.0

Data: 15/12/2026. A licença Apache-2.0 do projeto foi preservada. As dependências Python de runtime não mudaram em relação à v0.1.0 (mesmas versões e licenças; inventário em `runtime-licenses-v0.2.0.json`, gerado de uma instalação limpa da wheel).

Componentes novos, todos executados como ferramentas externas e **não redistribuídos** no wheel/sdist: Syft 1.57.2 (Apache-2.0), Nuclei 3.11.1 (MIT), Conftest 0.71.1 (Apache-2.0, inclui OPA 1.21.1, Apache-2.0) e OWASP ZAP 2.17.1 (Apache-2.0). As licenças foram conferidas nos repositórios oficiais e, para Conftest e ZAP, no arquivo LICENSE do release. O Java usado pelo ZAP vem da imagem do runner do GitHub e também não é distribuído. As regras Rego, o plano ZAP, o template Nuclei e o corpus de IA são próprios do projeto e acompanham o wheel.

Schemas oficiais vendorizados apenas para testes e fora do wheel: CycloneDX 1.6 (Apache-2.0, com LICENSE preservado) e SARIF 2.1.0 do OASIS (conteúdo do repositório sob as políticas do OASIS, modo RF on RAND; LICENSE.md preservado). Actions novas fixadas por SHA: `actions/attest-build-provenance` v4.2.2 (MIT).

Esta revisão documenta componentes adotados e forma de distribuição. Não é auditoria jurídica completa, certificação de conformidade nem declaração de ausência de vulnerabilidades. Novas dependências ou redistribuição de binários exigem nova revisão antes de release.
