# ADR 0011 — Políticas Kubernetes com Conftest

Data: 15/12/2026. Estado: aceita; validada localmente com o binário real. Evidências remotas no PR correspondente.

Conftest 0.71.1 (Apache-2.0, OPA 1.21.1) avalia manifests Kubernetes estáticos com políticas Rego centrais. Foi escolhido em vez de Kyverno CLI por ser um binário único, sem cluster, com saída JSON estável e verificável por hash. Não há contato com cluster, rede, `kubectl`, Helm ou renderização de templates.

Fronteiras: o consumidor fornece somente manifests como dados. Políticas, dados auxiliares e flags vêm do core. O comando recebe o binário por path absoluto fora do repositório e SHA-256 do executável; o instalador do CI verifica o hash do tarball oficial e extrai apenas o membro `conftest`. O processo roda com ambiente mínimo, `HOME` temporário, timeout, stdout limitado e stderr descartado. O cwd é um diretório temporário sem arquivos do consumidor, e os manifests são passados explicitamente como `source/<relativo>`, para que nenhuma configuração do consumidor seja carregada. Não usa `--update`, `--data`, `--no-fail` nem bundles remotos.

Seleção: somente `.yaml`/`.yml` com `apiVersion:` e `kind:`, até 200 arquivos; o snapshot reaproveita limites e recusa symlinks. Sem manifests, o scanner fica `not_applicable` e o gate `incomplete`; nunca PASS vazio. Arquivos YAML inválidos ou templates Helm com `{{` fazem a execução falhar (fail-closed), não são ignorados em silêncio.

Regras iniciais (`K8S-001` a `K8S-008`): container privilegiado, `allowPrivilegeEscalation` não bloqueado, execução como root não impedida, namespaces do host, `hostPath`, imagem sem tag imutável ou digest, capabilities perigosas (`ALL`, `SYS_ADMIN`, `NET_ADMIN`) e limite de memória ausente. Cobrem Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job e CronJob, incluindo `initContainers`. Não é um benchmark completo (CIS/Pod Security Standards): sem NetworkPolicy, RBAC, secrets, ServiceAccount nem admission real.

Contrato: reutiliza `security-report/v1` com categoria `iac`, scanner `conftest` e política `kubernetes-policy` (high/critical bloqueiam; medium até 10). `engine` fica nulo, pois o enum publicado não inclui Conftest, e o contrato não muda. O parser rejeita estrutura inesperada, namespace diferente, arquivos fora da lista, regras ou severidades fora do catálogo central, `warnings`/`exceptions` e exit code incoerente com as falhas. Título, severidade e remediação publicados vêm do catálogo do core, nunca do texto produzido pelo Rego. Fingerprint por regra e arquivo (sem linha: o Conftest não informa posição). O digest das regras cobre todos os `.rego`.

Sobreposição: o Trivy config do M3 já cobre misconfigurations de IaC, inclusive Kubernetes. O check de Conftest é independente e opcional, com política própria revisável; não substitui o Security Gate nem o IaC do M3.

Referências: [Conftest](https://www.conftest.dev/), [release v0.71.1](https://github.com/open-policy-agent/conftest/releases/tag/v0.71.1), [Rego](https://www.openpolicyagent.org/docs/policy-language).
