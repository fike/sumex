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
#    Omitted secret.defaultMode defaults to 0644 (420) in Kubernetes and must be denied.
deny contains msg if {
	some pod_spec in pod_specs
	some vol in pod_spec.volumes
	vol.secret
	mode := object.get(vol.secret, "defaultMode", 420)
	bits.and(mode, 2) != 0
	msg := sprintf("%s '%s': secret volume '%s' defaultMode %v must not be world-writable", [input.kind, input.metadata.name, vol.name, mode])
}

deny contains msg if {
	some pod_spec in pod_specs
	some vol in pod_spec.volumes
	vol.secret
	mode := object.get(vol.secret, "defaultMode", 420)
	bits.and(mode, 4) != 0
	msg := sprintf("%s '%s': secret volume '%s' defaultMode %v must not be world-readable", [input.kind, input.metadata.name, vol.name, mode])
}

deny contains msg if {
	some pod_spec in pod_specs
	some vol in pod_spec.volumes
	vol.secret
	mode := object.get(vol.secret, "defaultMode", 420)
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

deny contains msg if {
	some ctr in containers
	added := object.get(ctr, ["securityContext", "capabilities", "add"], [])
	count(added) > 0
	msg := sprintf("%s '%s' container '%s': securityContext.capabilities.add must be empty", [input.kind, input.metadata.name, ctr.name])
}

deny contains msg if {
	some pod_spec in pod_specs
	object.get(pod_spec, "hostNetwork", false) == true
	msg := sprintf("%s '%s': hostNetwork must not be true", [input.kind, input.metadata.name])
}

deny contains msg if {
	some pod_spec in pod_specs
	object.get(pod_spec, "hostPID", false) == true
	msg := sprintf("%s '%s': hostPID must not be true", [input.kind, input.metadata.name])
}

deny contains msg if {
	some pod_spec in pod_specs
	object.get(pod_spec, "hostIPC", false) == true
	msg := sprintf("%s '%s': hostIPC must not be true", [input.kind, input.metadata.name])
}

_has_seccomp_profile(pod_spec, ctr) if {
	object.get(pod_spec, ["securityContext", "seccompProfile", "type"], "") != ""
}

_has_seccomp_profile(pod_spec, ctr) if {
	object.get(ctr, ["securityContext", "seccompProfile", "type"], "") != ""
}

deny contains msg if {
	some pod_spec in pod_specs
	some ctr in array.concat(object.get(pod_spec, "containers", []), object.get(pod_spec, "initContainers", []))
	not _has_seccomp_profile(pod_spec, ctr)
	msg := sprintf("%s '%s' container '%s': securityContext.seccompProfile.type must be set", [input.kind, input.metadata.name, ctr.name])
}

# 7. Control plane Deployment must remain a single replica to protect SQLite WAL + audit.jsonl.
deny contains msg if {
	input.kind == "Deployment"
	contains(input.metadata.name, "control-plane")
	input.spec.replicas > 1
	msg := sprintf("Deployment '%s': control-plane replicas=%v must be <= 1", [input.metadata.name, input.spec.replicas])
}

# 8. Control plane Deployment without --k8s-api-url must disable ServiceAccount token automount.
_uses_k8s_api(pod_spec) if {
	some ctr in pod_spec.containers
	some arg in object.get(ctr, "args", [])
	startswith(arg, "--k8s-api-url=")
}

deny contains msg if {
	input.kind == "Deployment"
	contains(input.metadata.name, "control-plane")
	pod_spec := input.spec.template.spec
	not _uses_k8s_api(pod_spec)
	object.get(pod_spec, "automountServiceAccountToken", true) != false
	msg := sprintf("Deployment '%s': control-plane without --k8s-api-url must set automountServiceAccountToken: false", [input.metadata.name])
}

# 9. Control-plane NetworkPolicy with Egress must allow DNS (UDP/TCP 53) and at least one non-DNS egress rule.
_np_allows_dns(egress_rules, proto) if {
	some rule in egress_rules
	some port in object.get(rule, "ports", [])
	upper(object.get(port, "protocol", "")) == proto
	port.port == 53
}

_np_has_non_dns_egress(egress_rules) if {
	some rule in egress_rules
	some port in object.get(rule, "ports", [])
	port.port != 53
}

_np_has_non_dns_egress(egress_rules) if {
	some rule in egress_rules
	count(object.get(rule, "ports", [])) == 0
	count(object.get(rule, "to", [])) > 0
}

deny contains msg if {
	input.kind == "NetworkPolicy"
	object.get(input.metadata, ["labels", "app.kubernetes.io/component"], "") == "control-plane"
	"Egress" in object.get(input.spec, "policyTypes", [])
	egress := object.get(input.spec, "egress", [])
	not _np_allows_dns(egress, "UDP")
	msg := sprintf("NetworkPolicy '%s': control-plane Egress must allow UDP port 53 DNS", [input.metadata.name])
}

deny contains msg if {
	input.kind == "NetworkPolicy"
	object.get(input.metadata, ["labels", "app.kubernetes.io/component"], "") == "control-plane"
	"Egress" in object.get(input.spec, "policyTypes", [])
	egress := object.get(input.spec, "egress", [])
	not _np_allows_dns(egress, "TCP")
	msg := sprintf("NetworkPolicy '%s': control-plane Egress must allow TCP port 53 DNS", [input.metadata.name])
}

deny contains msg if {
	input.kind == "NetworkPolicy"
	object.get(input.metadata, ["labels", "app.kubernetes.io/component"], "") == "control-plane"
	"Egress" in object.get(input.spec, "policyTypes", [])
	egress := object.get(input.spec, "egress", [])
	not _np_has_non_dns_egress(egress)
	msg := sprintf("NetworkPolicy '%s': control-plane Egress must allow worker-pool/kata-pool or extraEgress beyond DNS", [input.metadata.name])
}

# 10. Helm control-plane Service must carry app.kubernetes.io/instance to match ServiceMonitor selector.
deny contains msg if {
	input.kind == "Service"
	labels := object.get(input.metadata, "labels", {})
	object.get(labels, "app.kubernetes.io/component", "") == "control-plane"
	object.get(labels, "app.kubernetes.io/instance", "") == ""
	msg := sprintf("Service '%s': control-plane Service must set metadata.labels['app.kubernetes.io/instance'] for ServiceMonitor matching", [input.metadata.name])
}

deny contains msg if {
	input.kind == "ServiceMonitor"
	match := object.get(input.spec, ["selector", "matchLabels"], {})
	object.get(match, "app.kubernetes.io/component", "") == "control-plane"
	object.get(match, "app.kubernetes.io/instance", "") == ""
	msg := sprintf("ServiceMonitor '%s': selector.matchLabels must include 'app.kubernetes.io/instance'", [input.metadata.name])
}

# 11. PodDisruptionBudget must define minAvailable or maxUnavailable.
deny contains msg if {
	input.kind == "PodDisruptionBudget"
	spec := object.get(input, "spec", {})
	object.get(spec, "minAvailable", null) == null
	object.get(spec, "maxUnavailable", null) == null
	msg := sprintf("PodDisruptionBudget '%s': spec must set minAvailable or maxUnavailable", [input.metadata.name])
}

# 12. cert-manager Certificate pod wildcard SANs must use .pod.cluster.local (never *.<ns>.pod.<pool>).
deny contains msg if {
	input.kind == "Certificate"
	some dns in object.get(input.spec, "dnsNames", [])
	contains(dns, ".pod.")
	not endswith(dns, ".pod.cluster.local")
	msg := sprintf("Certificate '%s': pod DNS SAN '%s' must end with '.pod.cluster.local'", [input.metadata.name, dns])
}

# 13. All containers and initContainers must define CPU/memory requests and limits.
_has_resources(ctr) if {
	req := object.get(ctr, ["resources", "requests"], {})
	lim := object.get(ctr, ["resources", "limits"], {})
	object.get(req, "cpu", "") != ""
	object.get(req, "memory", "") != ""
	object.get(lim, "cpu", "") != ""
	object.get(lim, "memory", "") != ""
}

deny contains msg if {
	some ctr in containers
	not _has_resources(ctr)
	msg := sprintf("%s '%s' container '%s': resources.requests and resources.limits (cpu, memory) must be set", [input.kind, input.metadata.name, ctr.name])
}

# 14. Overlay/local DaemonSets must not mount unused /dev/kvm hostPath devices.
_mounts_dev_kvm(pod_spec) if {
	some vol in object.get(pod_spec, "volumes", [])
	object.get(vol, ["hostPath", "path"], "") == "/dev/kvm"
}

_mounts_dev_kvm(pod_spec) if {
	some ctr in object.get(pod_spec, "containers", [])
	some vm in object.get(ctr, "volumeMounts", [])
	vm.mountPath == "/dev/kvm"
}

deny contains msg if {
	input.kind == "DaemonSet"
	some ctr in input.spec.template.spec.containers
	some arg in object.get(ctr, "args", [])
	arg in {"--runner=overlay", "--runner=local"}
	_mounts_dev_kvm(input.spec.template.spec)
	msg := sprintf("DaemonSet '%s': %s must not mount unused /dev/kvm", [input.metadata.name, arg])
}

# 15. Pool B compile-cache-seed and offline-cache volumes and volumeMounts in SandboxTemplate must be strictly readOnly: true.
deny contains msg if {
	input.kind == "SandboxTemplate"
	some ctr in containers
	some vm in object.get(ctr, "volumeMounts", [])
	vm.name == "offline-cache"
	object.get(vm, "readOnly", false) != true
	msg := sprintf("SandboxTemplate '%s' container '%s': volumeMount 'offline-cache' must set readOnly: true", [input.metadata.name, ctr.name])
}

deny contains msg if {
	input.kind == "SandboxTemplate"
	some pod_spec in pod_specs
	some vol in object.get(pod_spec, "volumes", [])
	vol.name == "offline-cache"
	vol.persistentVolumeClaim
	object.get(vol.persistentVolumeClaim, "readOnly", false) != true
	msg := sprintf("SandboxTemplate '%s': PVC volume 'offline-cache' must set persistentVolumeClaim.readOnly: true", [input.metadata.name])
}

deny contains msg if {
	input.kind == "SandboxTemplate"
	some ctr in containers
	some vm in object.get(ctr, "volumeMounts", [])
	vm.name == "compile-cache-seed"
	object.get(vm, "readOnly", false) != true
	msg := sprintf("SandboxTemplate '%s' container '%s': volumeMount 'compile-cache-seed' must set readOnly: true", [input.metadata.name, ctr.name])
}

deny contains msg if {
	input.kind == "SandboxTemplate"
	some pod_spec in pod_specs
	some vol in object.get(pod_spec, "volumes", [])
	vol.name == "compile-cache-seed"
	vol.persistentVolumeClaim
	object.get(vol.persistentVolumeClaim, "readOnly", false) != true
	msg := sprintf("SandboxTemplate '%s': PVC volume 'compile-cache-seed' must set persistentVolumeClaim.readOnly: true", [input.metadata.name])
}

# 16. Pool B compiler-cache volumes/mounts must be readOnly: true, --sccache-dir / SUMEX_WORKER_SCCACHE_DIR requires
#     --sccache-read-only / SUMEX_WORKER_SCCACHE_READ_ONLY=true, and SandboxTemplate must never configure
#     --cargo-target-seed-publish-dir / SUMEX_WORKER_CARGO_TARGET_SEED_PUBLISH_DIR.
_env_value(ctr, name) := val if {
	some entry in object.get(ctr, "env", [])
	entry.name == name
	val := object.get(entry, "value", "")
}

_has_sccache_dir(ctr) if {
	some arg in object.get(ctr, "args", [])
	arg == "--sccache-dir"
}

_has_sccache_dir(ctr) if {
	some arg in object.get(ctr, "args", [])
	startswith(arg, "--sccache-dir=")
}

_has_sccache_dir(ctr) if {
	_env_value(ctr, "SUMEX_WORKER_SCCACHE_DIR") != ""
}

_has_sccache_read_only(ctr) if {
	some arg in object.get(ctr, "args", [])
	arg in {"--sccache-read-only", "--sccache-read-only=true"}
}

_has_sccache_read_only(ctr) if {
	lower(_env_value(ctr, "SUMEX_WORKER_SCCACHE_READ_ONLY")) in {"true", "1"}
}

_has_seed_publish_dir(ctr) if {
	some arg in object.get(ctr, "args", [])
	arg == "--cargo-target-seed-publish-dir"
}

_has_seed_publish_dir(ctr) if {
	some arg in object.get(ctr, "args", [])
	startswith(arg, "--cargo-target-seed-publish-dir=")
}

_has_seed_publish_dir(ctr) if {
	_env_value(ctr, "SUMEX_WORKER_CARGO_TARGET_SEED_PUBLISH_DIR") != ""
}

deny contains msg if {
	input.kind == "SandboxTemplate"
	some ctr in containers
	some vm in object.get(ctr, "volumeMounts", [])
	vm.name == "compiler-cache"
	object.get(vm, "readOnly", false) != true
	msg := sprintf("SandboxTemplate '%s' container '%s': volumeMount 'compiler-cache' must set readOnly: true", [input.metadata.name, ctr.name])
}

deny contains msg if {
	input.kind == "SandboxTemplate"
	some pod_spec in pod_specs
	some vol in object.get(pod_spec, "volumes", [])
	vol.name == "compiler-cache"
	vol.persistentVolumeClaim
	object.get(vol.persistentVolumeClaim, "readOnly", false) != true
	msg := sprintf("SandboxTemplate '%s': PVC volume 'compiler-cache' must set persistentVolumeClaim.readOnly: true", [input.metadata.name])
}

deny contains msg if {
	input.kind == "SandboxTemplate"
	some ctr in containers
	_has_sccache_dir(ctr)
	not _has_sccache_read_only(ctr)
	msg := sprintf("SandboxTemplate '%s' container '%s': --sccache-dir requires --sccache-read-only", [input.metadata.name, ctr.name])
}

deny contains msg if {
	input.kind == "SandboxTemplate"
	some ctr in containers
	_has_seed_publish_dir(ctr)
	msg := sprintf("SandboxTemplate '%s' container '%s': must not pass --cargo-target-seed-publish-dir", [input.metadata.name, ctr.name])
}

# 17. Workers/servers running local steps in Deployment or SandboxTemplate must enable kernel isolation (best-effort or strict),
#     and SandboxTemplate containers must never mount the admin SUMEX_AUTH_TOKEN.
_uses_local_runner(ctr) if {
	some arg in object.get(ctr, "args", [])
	arg == "--runner=local"
}

_uses_local_runner(ctr) if {
	args := object.get(ctr, "args", [])
	some i
	args[i] == "--runner"
	args[i + 1] == "local"
}

_uses_hybrid_runner(ctr) if {
	some arg in object.get(ctr, "args", [])
	arg == "--runner=hybrid"
}

_uses_hybrid_runner(ctr) if {
	args := object.get(ctr, "args", [])
	some i
	args[i] == "--runner"
	args[i + 1] == "hybrid"
}

_uses_overlay_hybrid_backend(ctr) if {
	some arg in object.get(ctr, "args", [])
	arg == "--hybrid-local-backend=overlay"
}

_uses_overlay_hybrid_backend(ctr) if {
	args := object.get(ctr, "args", [])
	some i
	args[i] == "--hybrid-local-backend"
	args[i + 1] == "overlay"
}

_has_enabled_kernel_isolation(ctr) if {
	some arg in object.get(ctr, "args", [])
	arg in {"--kernel-isolation=best-effort", "--kernel-isolation=strict"}
}

_has_enabled_kernel_isolation(ctr) if {
	args := object.get(ctr, "args", [])
	some i
	args[i] == "--kernel-isolation"
	args[i + 1] in {"best-effort", "strict"}
}

_has_enabled_kernel_isolation(ctr) if {
	lower(_env_value(ctr, "SUMEX_KERNEL_ISOLATION")) in {"best-effort", "strict"}
}

deny contains msg if {
	input.kind in {"Deployment", "SandboxTemplate"}
	some ctr in containers
	ctr.name == "sumex-worker"
	_uses_local_runner(ctr)
	not _has_enabled_kernel_isolation(ctr)
	msg := sprintf("%s '%s' container '%s': --runner=local requires --kernel-isolation=best-effort or strict", [input.kind, input.metadata.name, ctr.name])
}

deny contains msg if {
	input.kind == "Deployment"
	some ctr in containers
	ctr.name == "sumex-server"
	_uses_local_runner(ctr)
	not _has_enabled_kernel_isolation(ctr)
	msg := sprintf("%s '%s' container '%s': --runner=local requires --kernel-isolation=best-effort or strict", [input.kind, input.metadata.name, ctr.name])
}

deny contains msg if {
	input.kind == "Deployment"
	some ctr in containers
	ctr.name == "sumex-server"
	_uses_hybrid_runner(ctr)
	not _uses_overlay_hybrid_backend(ctr)
	not _has_enabled_kernel_isolation(ctr)
	msg := sprintf("%s '%s' container '%s': --runner=hybrid without --hybrid-local-backend=overlay requires --kernel-isolation=best-effort or strict", [input.kind, input.metadata.name, ctr.name])
}

deny contains msg if {
	input.kind == "SandboxTemplate"
	some ctr in containers
	some e in object.get(ctr, "env", [])
	e.name == "SUMEX_AUTH_TOKEN"
	msg := sprintf("SandboxTemplate '%s' container '%s': must not mount admin SUMEX_AUTH_TOKEN; use a dedicated SUMEX_WORKER_AUTH_TOKEN secret", [input.metadata.name, ctr.name])
}

deny contains msg if {
	input.kind == "Deployment"
	object.get(object.get(input.metadata, "labels", {}), "app.kubernetes.io/component", "") == "worker-pool"
	some ctr in containers
	some e in object.get(ctr, "env", [])
	e.name == "SUMEX_AUTH_TOKEN"
	msg := sprintf("Deployment '%s' container '%s': worker-pool must not mount admin SUMEX_AUTH_TOKEN; use a dedicated SUMEX_WORKER_AUTH_TOKEN secret", [input.metadata.name, ctr.name])
}

# 18. Control-plane NetworkPolicy must not grant unrestricted same-namespace podSelector: {}
#     ingress (which would expose HTTP port 8080 to untrusted kata-pool pods by default).
deny contains msg if {
	input.kind == "NetworkPolicy"
	object.get(input.metadata, ["labels", "app.kubernetes.io/component"], "") == "control-plane"
	some rule in object.get(input.spec, "ingress", [])
	some peer in object.get(rule, "from", [])
	ps := object.get(peer, "podSelector", null)
	is_object(ps)
	count(object.get(ps, "matchLabels", {})) == 0
	count(object.get(ps, "matchExpressions", [])) == 0
	not peer.namespaceSelector
	msg := sprintf("NetworkPolicy '%s': control-plane ingress must not use empty podSelector {} (exclude kata-pool via matchExpressions NotIn or explicit httpFrom)", [input.metadata.name])
}

# 19. Worker-pool NetworkPolicy egress ipBlocks must block IPv4/IPv6 cloud metadata CIDRs,
#     never mix IPv4/IPv6 in except, and never emit an except entry equal to cidr.
deny contains msg if {
	input.kind == "NetworkPolicy"
	object.get(input.metadata, ["labels", "app.kubernetes.io/component"], "") == "worker-pool"
	some rule in object.get(input.spec, "egress", [])
	some peer in object.get(rule, "to", [])
	blk := peer.ipBlock
	blk.cidr == "0.0.0.0/0"
	not ("169.254.0.0/16" in object.get(blk, "except", []))
	msg := sprintf("NetworkPolicy '%s': worker-pool egress 0.0.0.0/0 must exclude 169.254.0.0/16", [input.metadata.name])
}

deny contains msg if {
	input.kind == "NetworkPolicy"
	object.get(input.metadata, ["labels", "app.kubernetes.io/component"], "") == "worker-pool"
	some rule in object.get(input.spec, "egress", [])
	some peer in object.get(rule, "to", [])
	blk := peer.ipBlock
	blk.cidr == "::/0"
	not ("fd00:ec2::254/128" in object.get(blk, "except", []))
	msg := sprintf("NetworkPolicy '%s': worker-pool egress ::/0 must exclude fd00:ec2::254/128", [input.metadata.name])
}

deny contains msg if {
	input.kind == "NetworkPolicy"
	object.get(input.metadata, ["labels", "app.kubernetes.io/component"], "") == "worker-pool"
	some rule in object.get(input.spec, "egress", [])
	some peer in object.get(rule, "to", [])
	blk := peer.ipBlock
	not contains(blk.cidr, ":")
	some ex in object.get(blk, "except", [])
	contains(ex, ":")
	msg := sprintf("NetworkPolicy '%s': IPv4 ipBlock '%s' must not contain IPv6 except '%s'", [input.metadata.name, blk.cidr, ex])
}

deny contains msg if {
	input.kind == "NetworkPolicy"
	object.get(input.metadata, ["labels", "app.kubernetes.io/component"], "") == "worker-pool"
	some rule in object.get(input.spec, "egress", [])
	some peer in object.get(rule, "to", [])
	blk := peer.ipBlock
	contains(blk.cidr, ":")
	some ex in object.get(blk, "except", [])
	not contains(ex, ":")
	msg := sprintf("NetworkPolicy '%s': IPv6 ipBlock '%s' must not contain IPv4 except '%s'", [input.metadata.name, blk.cidr, ex])
}

deny contains msg if {
	input.kind == "NetworkPolicy"
	object.get(input.metadata, ["labels", "app.kubernetes.io/component"], "") == "worker-pool"
	some rule in object.get(input.spec, "egress", [])
	some peer in object.get(rule, "to", [])
	blk := peer.ipBlock
	some ex in object.get(blk, "except", [])
	ex == blk.cidr
	msg := sprintf("NetworkPolicy '%s': ipBlock except '%s' must not equal cidr", [input.metadata.name, ex])
}
