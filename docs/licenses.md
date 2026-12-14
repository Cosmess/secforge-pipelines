# Revisão de licenças — v0.1.0

Data: 14/12/2026. A licença Apache-2.0 existente do projeto foi preservada. O wheel/sdist contém o core e assets próprios, sem incorporar binários Semgrep/Trivy/Gitleaks nem dependências Python vendorizadas.

Metadados das dependências de runtime efetivamente instaladas estão em `runtime-licenses-v0.1.0.json`: Pydantic/Pydantic Core, PyYAML, annotated-types e typing-inspection usam MIT; typing-extensions usa PSF-2.0. As versões exatas e hashes transitivos estão no uv.lock. A instalação de dependências permanece separada da distribuição do core, preservando seus arquivos de licença próprios.

Scanners são executáveis externos: Semgrep CE 1.145.0 (LGPL-2.1), Trivy 0.77.0 (Apache-2.0) e Gitleaks 8.30.0 (MIT), conforme referências oficiais dos ADRs 0004/0007. As regras Semgrep do projeto são próprias; não foi copiada uma coleção comercial. Os checks IaC são embutidos na distribuição Trivy. Não há dependência obrigatória de licença paga.

Actions oficiais checkout/setup-python/upload-artifact/download-artifact usam MIT e estão fixadas por SHA. Ferramentas de qualidade e seus metadados constam em `dependencies.json`. O lock isolado do Semgrep preserva resolução/hashes das dependências da ferramenta; o projeto não as redistribui como código próprio.

Esta revisão documenta componentes adotados e forma de distribuição. Não é auditoria jurídica completa de todos os fornecedores, certificação de conformidade ou declaração de ausência de vulnerabilidades. Novas dependências, regras de terceiros ou redistribuição de binários exigem nova revisão antes de release.
