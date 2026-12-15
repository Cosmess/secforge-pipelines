# Políticas centrais revisadas; o consumidor fornece apenas manifests como dados.
package main

import rego.v1

workload_kinds := {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}

pod_spec := input.spec if input.kind == "Pod"

pod_spec := input.spec.jobTemplate.spec.template.spec if input.kind == "CronJob"

pod_spec := input.spec.template.spec if {
	input.kind in workload_kinds
	not input.kind in {"Pod", "CronJob"}
}

containers contains c if some c in pod_spec.containers

containers contains c if some c in pod_spec.initContainers

finding(rule, severity, text) := {"msg": text, "rule": rule, "severity": severity}

deny contains finding("K8S-001", "high", "Container privilegiado") if {
	some c in containers
	c.securityContext.privileged == true
}

deny contains finding("K8S-002", "medium", "Escalonamento de privilégio não bloqueado") if {
	some c in containers
	not c.securityContext.allowPrivilegeEscalation == false
}

deny contains finding("K8S-003", "medium", "Execução como root não impedida") if {
	some c in containers
	not c.securityContext.runAsNonRoot == true
	not pod_spec.securityContext.runAsNonRoot == true
}

deny contains finding("K8S-004", "high", "Namespace de rede, PID ou IPC do host compartilhado") if {
	some field in {"hostNetwork", "hostPID", "hostIPC"}
	pod_spec[field] == true
}

deny contains finding("K8S-005", "high", "Volume hostPath montado") if {
	some v in pod_spec.volumes
	v.hostPath
}

deny contains finding("K8S-006", "medium", "Imagem sem tag imutável ou digest") if {
	some c in containers
	not immutable_image(c.image)
}

deny contains finding("K8S-007", "high", "Capability perigosa adicionada") if {
	some c in containers
	some cap in c.securityContext.capabilities.add
	upper(cap) in {"ALL", "SYS_ADMIN", "NET_ADMIN"}
}

deny contains finding("K8S-008", "low", "Limites de recursos ausentes") if {
	some c in containers
	not c.resources.limits.memory
}

immutable_image(image) if contains(image, "@sha256:")

immutable_image(image) if {
	not contains(image, "@")
	parts := split(image, ":")
	count(parts) > 1
	tag := parts[count(parts) - 1]
	not contains(tag, "/")
	tag != "latest"
}
