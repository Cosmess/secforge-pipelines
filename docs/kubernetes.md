# Políticas Kubernetes — M4

Disponível no desenvolvimento pós-v0.1.0. Decisões e limites: [ADR 0011](adr/0011-politicas-kubernetes.md).

```bash
security-pipeline kubernetes --repo . --binary /abs/conftest --binary-sha256 sha256:<hex> --output out/
```

Avalia manifests Kubernetes YAML estáticos com políticas Rego **centrais** (Conftest 0.71.1, fixado por hash). Não usa cluster, rede, Helm nem políticas do consumidor. Escreve `report.json`/`report.md` (`security-report/v1`, categoria `iac`, scanner `conftest`) e retorna 0 (pass), 1 (fail), 2 (erro de entrada) ou 3 (incompleto/não aplicável).

| Regra | Severidade | Verifica |
|---|---|---|
| K8S-001 | high | container privilegiado |
| K8S-002 | medium | `allowPrivilegeEscalation` não bloqueado |
| K8S-003 | medium | `runAsNonRoot` ausente |
| K8S-004 | high | `hostNetwork`/`hostPID`/`hostIPC` |
| K8S-005 | high | volume `hostPath` |
| K8S-006 | medium | imagem sem tag imutável ou digest (`latest`, sem tag) |
| K8S-007 | high | capabilities `ALL`, `SYS_ADMIN`, `NET_ADMIN` |
| K8S-008 | low | `resources.limits.memory` ausente |

Workflow reutilizável `kubernetes.yml` (`contents: read`, core por SHA, Conftest por hash) com check próprio **Kubernetes Policy**; é opcional e independente do Security Gate.

Limites: sem manifests detectados, o resultado é `not_applicable`/incompleto, nunca aprovação. Helm/Kustomize não são renderizados; YAML inválido ou com `{{` falha de forma fechada. Sem linha de código nos findings. Um PASS não comprova segurança do cluster nem cobre RBAC, NetworkPolicy ou admission.

Exemplos de laboratório: `examples/kubernetes/safe` (pass) e `examples/kubernetes/vulnerable` (reprova com 3 high).
