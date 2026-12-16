# SPDX-License-Identifier: Apache-2.0
package main

import rego.v1

# Extract pod spec objects across Deployments, DaemonSets, StatefulSets, CronJobs, and SandboxTemplates.
pod_specs contains pod_spec if {
	input.kind in {"Deployment", "DaemonSet", "StatefulSet"}
	pod_spec := input.spec.template.spec
}

pod_specs contains pod_spec if {
	input.kind == "CronJob"
	pod_spec := input.spec.jobTemplate.spec.template.spec
}

pod_specs contains pod_spec if {
	input.kind == "SandboxTemplate"
	pod_spec := input.spec.podTemplate.spec
}

containers contains ctr if {
	some pod_spec in pod_specs
	some ctr in pod_spec.containers
}

containers contains ctr if {
	some pod_spec in pod_specs
	some ctr in pod_spec.initContainers
}

# 1. Secret and ConfigMap volume defaultMode must stay non-root readable and non-world-writable.
deny contains msg if {
	some pod_spec in pod_specs
	some vol in pod_spec.volumes
	mode := vol.secret.defaultMode
	bits.and(mode, 2) != 0
	msg := sprintf("%s '%s': secret volume '%s' defaultMode %v must not be world-writable", [input.kind, input.metadata.name, vol.name, mode])
}

deny contains msg if {
	some pod_spec in pod_specs
	some vol in pod_spec.volumes
	mode := vol.secret.defaultMode
	bits.and(mode, 4) != 0
	msg := sprintf("%s '%s': secret volume '%s' defaultMode %v must not be world-readable", [input.kind, input.metadata.name, vol.name, mode])
}

deny contains msg if {
	some pod_spec in pod_specs
	some vol in pod_spec.volumes
	mode := vol.secret.defaultMode
	bits.and(mode, 32) == 0
	msg := sprintf("%s '%s': secret volume '%s' defaultMode %v must include group-read (0440) for non-root fsGroup access", [input.kind, input.metadata.name, vol.name, mode])
}

deny contains msg if {
	some pod_spec in pod_specs
	some vol in pod_spec.volumes
	mode := vol.configMap.defaultMode
	bits.and(mode, 2) != 0
	msg := sprintf("%s '%s': configMap volume '%s' defaultMode %v must not be world-writable", [input.kind, input.metadata.name, vol.name, mode])
}

deny contains msg if {
	some pod_spec in pod_specs
	some vol in pod_spec.volumes
	mode := vol.configMap.defaultMode
	bits.and(mode, 32) == 0
	msg := sprintf("%s '%s': configMap volume '%s' defaultMode %v must include group-read for non-root fsGroup access", [input.kind, input.metadata.name, vol.name, mode])
}

# 2. Kata SandboxTemplate networkPolicy egress must allow DNS port 53 over both UDP and TCP.
_sandbox_allows_dns(proto) if {
	input.kind == "SandboxTemplate"
	some rule in input.spec.networkPolicy.egress
	some port in rule.ports
	upper(port.protocol) == proto
	port.port == 53
}

deny contains msg if {
	input.kind == "SandboxTemplate"
	not _sandbox_allows_dns("UDP")
	msg := sprintf("SandboxTemplate '%s': networkPolicy.egress must allow UDP port 53 DNS", [input.metadata.name])
}

deny contains msg if {
	input.kind == "SandboxTemplate"
	not _sandbox_allows_dns("TCP")
	msg := sprintf("SandboxTemplate '%s': networkPolicy.egress must allow TCP port 53 DNS", [input.metadata.name])
}

# 3. Forbid scientific notation (e.g., 6.048e+06) in container args rendered by Helm/YAML.
deny contains msg if {
	some ctr in containers
	some arg in ctr.args
	is_string(arg)
	regex.match("(=|^)[0-9]+(\\.[0-9]+)?[eE][+-]?[0-9]+$", arg)
	msg := sprintf("%s '%s' container '%s': arg '%s' must not use scientific notation", [input.kind, input.metadata.name, ctr.name, arg])
}

# 4. Deployments with writable RWO PVCs must use strategy.type == "Recreate".
_mounts_writable_pvc(pod_spec) if {
	some vol in pod_spec.volumes
	vol.persistentVolumeClaim
	not vol.persistentVolumeClaim.readOnly
}

deny contains msg if {
	input.kind == "Deployment"
	_mounts_writable_pvc(input.spec.template.spec)
	object.get(input.spec, ["strategy", "type"], "") != "Recreate"
	msg := sprintf("Deployment '%s': mounts a RWO PersistentVolumeClaim and must set spec.strategy.type: Recreate", [input.metadata.name])
}

# 5. Workers, runners, Kata sandboxes, and backup jobs must disable ServiceAccount token automounting.
_requires_no_sa_token if {
	input.kind in {"SandboxTemplate", "DaemonSet", "CronJob"}
}

_requires_no_sa_token if {
	input.kind == "Deployment"
	object.get(input.metadata, ["labels", "app.kubernetes.io/component"], "") == "worker-pool"
}

_requires_no_sa_token if {
	input.kind == "Deployment"
	contains(input.metadata.name, "worker")
}

deny contains msg if {
	_requires_no_sa_token
	some pod_spec in pod_specs
	object.get(pod_spec, "automountServiceAccountToken", true) != false
	msg := sprintf("%s '%s': must set automountServiceAccountToken: false", [input.kind, input.metadata.name])
}

# 6. Hardened container & initContainer securityContext invariants.
deny contains msg if {
	some ctr in containers
	sc := object.get(ctr, "securityContext", {})
	object.get(sc, "privileged", false) == true
	msg := sprintf("%s '%s' container '%s': privileged must not be true", [input.kind, input.metadata.name, ctr.name])
}

deny contains msg if {
	some ctr in containers
	sc := object.get(ctr, "securityContext", {})
	object.get(sc, "runAsNonRoot", false) != true
	msg := sprintf("%s '%s' container '%s': securityContext.runAsNonRoot must be true", [input.kind, input.metadata.name, ctr.name])
}

deny contains msg if {
	some ctr in containers
	sc := object.get(ctr, "securityContext", {})
	object.get(sc, "allowPrivilegeEscalation", true) != false
	msg := sprintf("%s '%s' container '%s': securityContext.allowPrivilegeEscalation must be false", [input.kind, input.metadata.name, ctr.name])
}

deny contains msg if {
	some ctr in containers
	sc := object.get(ctr, "securityContext", {})
	object.get(sc, "readOnlyRootFilesystem", false) != true
	msg := sprintf("%s '%s' container '%s': securityContext.readOnlyRootFilesystem must be true", [input.kind, input.metadata.name, ctr.name])
}

_drops_all_caps(ctr) if {
	some cap in object.get(ctr, ["securityContext", "capabilities", "drop"], [])
	cap == "ALL"
}

deny contains msg if {
	some ctr in containers
	not _drops_all_caps(ctr)
	msg := sprintf("%s '%s' container '%s': securityContext.capabilities.drop must include 'ALL'", [input.kind, input.metadata.name, ctr.name])
}

# 7. Control plane Deployment must remain a single replica to protect SQLite WAL + audit.jsonl.
deny contains msg if {
	input.kind == "Deployment"
	contains(input.metadata.name, "control-plane")
	input.spec.replicas > 1
	msg := sprintf("Deployment '%s': control-plane replicas=%v must be <= 1", [input.metadata.name, input.spec.replicas])
}
