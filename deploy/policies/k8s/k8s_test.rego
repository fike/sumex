# SPDX-License-Identifier: Apache-2.0
package main

import rego.v1

_hardened_sc := {
	"privileged": false,
	"allowPrivilegeEscalation": false,
	"readOnlyRootFilesystem": true,
	"runAsNonRoot": true,
	"runAsUser": 10001,
	"seccompProfile": {"type": "RuntimeDefault"},
	"capabilities": {"drop": ["ALL"]},
}

_default_resources := {
	"requests": {"cpu": "100m", "memory": "128Mi"},
	"limits": {"cpu": "500m", "memory": "256Mi"},
}

test_valid_worker_deployment_passes if {
	res := deny with input as {
		"apiVersion": "apps/v1",
		"kind": "Deployment",
		"metadata": {"name": "sumex-worker-warm", "labels": {"app.kubernetes.io/component": "worker-pool"}},
		"spec": {
			"replicas": 2,
			"template": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"args": ["--drain-timeout-secs=30"],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
				"volumes": [{
					"name": "grpc-tls",
					"secret": {"secretName": "tls", "defaultMode": 288},
				}],
			}},
		},
	}
	count(res) == 0
}

test_secret_default_mode_0400_denied if {
	res := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-control-plane"},
		"spec": {
			"replicas": 1,
			"template": {"spec": {
				"containers": [{"name": "sumex-server", "securityContext": _hardened_sc}],
				"volumes": [{"name": "gh-key", "secret": {"defaultMode": 256}}],
			}},
		},
	}
	some msg in res
	contains(msg, "group-read")
}

test_secret_default_mode_0444_denied if {
	res := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-control-plane"},
		"spec": {
			"replicas": 1,
			"template": {"spec": {
				"containers": [{"name": "sumex-server", "securityContext": _hardened_sc}],
				"volumes": [{"name": "gh-key", "secret": {"defaultMode": 292}}],
			}},
		},
	}
	some msg in res
	contains(msg, "world-readable")
}

test_sandbox_missing_tcp_dns_denied if {
	res := deny with input as {
		"kind": "SandboxTemplate",
		"metadata": {"name": "sumex-kata-template"},
		"spec": {
			"networkPolicy": {"egress": [{"ports": [{"protocol": "UDP", "port": 53}]}]},
			"podTemplate": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{"name": "sumex-worker", "securityContext": _hardened_sc}],
			}},
		},
	}
	some msg in res
	contains(msg, "TCP port 53")
}

test_sandbox_with_udp_and_tcp_dns_passes if {
	res := deny with input as {
		"kind": "SandboxTemplate",
		"metadata": {"name": "sumex-kata-template"},
		"spec": {
			"networkPolicy": {"egress": [{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]},
			"podTemplate": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
			}},
		},
	}
	count(res) == 0
}

test_scientific_notation_arg_denied if {
	res := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-control-plane"},
		"spec": {
			"replicas": 1,
			"template": {"spec": {
				"containers": [{
					"name": "sumex-server",
					"args": ["--gc-max-age-secs=6.048e+06"],
					"securityContext": _hardened_sc,
				}],
			}},
		},
	}
	some msg in res
	contains(msg, "scientific notation")
}

test_rwo_pvc_without_recreate_denied if {
	res := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-control-plane"},
		"spec": {
			"replicas": 1,
			"strategy": {"type": "RollingUpdate"},
			"template": {"spec": {
				"containers": [{"name": "sumex-server", "securityContext": _hardened_sc}],
				"volumes": [{"name": "cas-data", "persistentVolumeClaim": {"claimName": "sumex-cas"}}],
			}},
		},
	}
	some msg in res
	contains(msg, "Recreate")
}

test_worker_automount_token_denied if {
	res := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-worker-warm", "labels": {"app.kubernetes.io/component": "worker-pool"}},
		"spec": {
			"replicas": 2,
			"template": {"spec": {
				"containers": [{"name": "sumex-worker", "securityContext": _hardened_sc}],
			}},
		},
	}
	some msg in res
	contains(msg, "automountServiceAccountToken")
}

test_control_plane_replicas_gt_1_denied if {
	res := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-control-plane"},
		"spec": {
			"replicas": 2,
			"template": {"spec": {
				"containers": [{"name": "sumex-server", "securityContext": _hardened_sc}],
			}},
		},
	}
	some msg in res
	contains(msg, "replicas")
}

test_control_plane_without_k8s_api_requires_automount_false if {
	res := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-control-plane"},
		"spec": {
			"replicas": 1,
			"template": {"spec": {
				"containers": [{
					"name": "sumex-server",
					"args": ["--runner=hybrid"],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
			}},
		},
	}
	some msg in res
	contains(msg, "automountServiceAccountToken")
}

test_control_plane_network_policy_dns_only_egress_denied if {
	res := deny with input as {
		"kind": "NetworkPolicy",
		"metadata": {"name": "sumex-control-plane", "labels": {"app.kubernetes.io/component": "control-plane"}},
		"spec": {
			"policyTypes": ["Ingress", "Egress"],
			"egress": [{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}],
		},
	}
	some msg in res
	contains(msg, "worker-pool/kata-pool")
}

test_control_plane_network_policy_with_worker_egress_passes if {
	res := deny with input as {
		"kind": "NetworkPolicy",
		"metadata": {"name": "sumex-control-plane", "labels": {"app.kubernetes.io/component": "control-plane"}},
		"spec": {
			"policyTypes": ["Ingress", "Egress"],
			"egress": [
				{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]},
				{"ports": [{"protocol": "TCP", "port": 50052}]},
			],
		},
	}
	count(res) == 0
}

test_control_plane_service_missing_instance_label_denied if {
	res := deny with input as {
		"kind": "Service",
		"metadata": {
			"name": "sumex-control-plane",
			"labels": {"app.kubernetes.io/name": "sumex", "app.kubernetes.io/component": "control-plane"},
		},
	}
	some msg in res
	contains(msg, "app.kubernetes.io/instance")
}

test_empty_pdb_denied if {
	res := deny with input as {
		"kind": "PodDisruptionBudget",
		"metadata": {"name": "sumex-worker-warm"},
		"spec": {},
	}
	some msg in res
	contains(msg, "minAvailable or maxUnavailable")
}

test_invalid_pod_wildcard_san_denied if {
	res := deny with input as {
		"kind": "Certificate",
		"metadata": {"name": "sumex-worker-grpc-tls"},
		"spec": {"dnsNames": ["*.sumex-system.pod.warm"]},
	}
	some msg in res
	contains(msg, ".pod.cluster.local")
}

test_container_missing_resources_denied if {
	res := deny with input as {
		"kind": "SandboxTemplate",
		"metadata": {"name": "sumex-kata-template"},
		"spec": {
			"networkPolicy": {"egress": [{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]},
			"podTemplate": {"spec": {
				"automountServiceAccountToken": false,
				"initContainers": [{"name": "stage-offline-cache", "securityContext": _hardened_sc}],
				"containers": [{"name": "sumex-worker", "resources": _default_resources, "securityContext": _hardened_sc}],
			}},
		},
	}
	some msg in res
	contains(msg, "resources.requests and resources.limits")
}

test_overlay_daemonset_dev_kvm_denied if {
	res := deny with input as {
		"kind": "DaemonSet",
		"metadata": {"name": "sumex-runner"},
		"spec": {"template": {"spec": {
			"automountServiceAccountToken": false,
			"containers": [{
				"name": "sumex-runner",
				"args": ["--runner=overlay"],
				"resources": _default_resources,
				"securityContext": _hardened_sc,
				"volumeMounts": [{"name": "dev-kvm", "mountPath": "/dev/kvm"}],
			}],
			"volumes": [{"name": "dev-kvm", "hostPath": {"path": "/dev/kvm"}}],
		}}},
	}
	some msg in res
	contains(msg, "/dev/kvm")
}

test_sandbox_compile_cache_seed_readonly_passes if {
	res := deny with input as {
		"kind": "SandboxTemplate",
		"metadata": {"name": "sumex-kata-template"},
		"spec": {
			"networkPolicy": {"egress": [{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]},
			"podTemplate": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"resources": _default_resources,
					"securityContext": _hardened_sc,
					"volumeMounts": [{"name": "compile-cache-seed", "mountPath": "/var/cache/sumex-target-seed", "readOnly": true}],
				}],
				"volumes": [{"name": "compile-cache-seed", "persistentVolumeClaim": {"claimName": "seed-pvc", "readOnly": true}}],
			}},
		},
	}
	count(res) == 0
}

test_sandbox_compile_cache_seed_writable_mount_denied if {
	res := deny with input as {
		"kind": "SandboxTemplate",
		"metadata": {"name": "sumex-kata-template"},
		"spec": {
			"networkPolicy": {"egress": [{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]},
			"podTemplate": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"resources": _default_resources,
					"securityContext": _hardened_sc,
					"volumeMounts": [{"name": "compile-cache-seed", "mountPath": "/var/cache/sumex-target-seed", "readOnly": false}],
				}],
				"volumes": [{"name": "compile-cache-seed", "persistentVolumeClaim": {"claimName": "seed-pvc", "readOnly": true}}],
			}},
		},
	}
	some msg in res
	contains(msg, "volumeMount 'compile-cache-seed' must set readOnly: true")
}

test_sandbox_compile_cache_seed_writable_pvc_denied if {
	res := deny with input as {
		"kind": "SandboxTemplate",
		"metadata": {"name": "sumex-kata-template"},
		"spec": {
			"networkPolicy": {"egress": [{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]},
			"podTemplate": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"resources": _default_resources,
					"securityContext": _hardened_sc,
					"volumeMounts": [{"name": "compile-cache-seed", "mountPath": "/var/cache/sumex-target-seed", "readOnly": true}],
				}],
				"volumes": [{"name": "compile-cache-seed", "persistentVolumeClaim": {"claimName": "seed-pvc"}}],
			}},
		},
	}
	some msg in res
	contains(msg, "persistentVolumeClaim.readOnly: true")
}

test_sandbox_compiler_cache_readonly_passes if {
	res := deny with input as {
		"kind": "SandboxTemplate",
		"metadata": {"name": "sumex-kata-template"},
		"spec": {
			"networkPolicy": {"egress": [{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]},
			"podTemplate": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"args": ["--sccache-dir=/var/cache/sumex-sccache", "--sccache-read-only"],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
					"volumeMounts": [{"name": "compiler-cache", "mountPath": "/var/cache/sumex-sccache", "readOnly": true}],
				}],
				"volumes": [{"name": "compiler-cache", "persistentVolumeClaim": {"claimName": "sccache-pvc", "readOnly": true}}],
			}},
		},
	}
	count(res) == 0
}

test_sandbox_compiler_cache_writable_and_missing_readonly_flag_denied if {
	res_mount := deny with input as {
		"kind": "SandboxTemplate",
		"metadata": {"name": "sumex-kata-template"},
		"spec": {
			"networkPolicy": {"egress": [{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]},
			"podTemplate": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"args": ["--sccache-dir=/var/cache/sumex-sccache"],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
					"volumeMounts": [{"name": "compiler-cache", "mountPath": "/var/cache/sumex-sccache", "readOnly": false}],
				}],
				"volumes": [{"name": "compiler-cache", "persistentVolumeClaim": {"claimName": "sccache-pvc"}}],
			}},
		},
	}
	some m1 in res_mount
	contains(m1, "volumeMount 'compiler-cache' must set readOnly: true")
	some m2 in res_mount
	contains(m2, "PVC volume 'compiler-cache' must set persistentVolumeClaim.readOnly: true")
	some m3 in res_mount
	contains(m3, "--sccache-dir requires --sccache-read-only")
}

test_sandbox_seed_publish_dir_denied if {
	res := deny with input as {
		"kind": "SandboxTemplate",
		"metadata": {"name": "sumex-kata-template"},
		"spec": {
			"networkPolicy": {"egress": [{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]},
			"podTemplate": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"args": ["--cargo-target-seed-publish-dir=/var/cache/sumex-target-seed"],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
			}},
		},
	}
	some msg in res
	contains(msg, "--cargo-target-seed-publish-dir")
}

test_secret_omitted_default_mode_denied if {
	res := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-control-plane"},
		"spec": {
			"replicas": 1,
			"template": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{"name": "sumex-server", "resources": _default_resources, "securityContext": _hardened_sc}],
				"volumes": [{"name": "gh-key", "secret": {"secretName": "s"}}],
			}},
		},
	}
	some msg in res
	contains(msg, "defaultMode 420")
}

test_host_namespaces_and_caps_add_and_missing_seccomp_denied if {
	res := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-control-plane"},
		"spec": {
			"replicas": 1,
			"template": {"spec": {
				"automountServiceAccountToken": false,
				"hostNetwork": true,
				"hostPID": true,
				"hostIPC": true,
				"containers": [{
					"name": "sumex-server",
					"resources": _default_resources,
					"securityContext": {
						"privileged": false,
						"allowPrivilegeEscalation": false,
						"readOnlyRootFilesystem": true,
						"runAsNonRoot": true,
						"runAsUser": 10001,
						"capabilities": {"drop": ["ALL"], "add": ["NET_ADMIN"]},
					},
				}],
			}},
		},
	}
	some m1 in res
	contains(m1, "capabilities.add")
	some m2 in res
	contains(m2, "hostNetwork")
	some m3 in res
	contains(m3, "hostPID")
	some m4 in res
	contains(m4, "hostIPC")
	some m5 in res
	contains(m5, "seccompProfile.type")
}

test_sandbox_offline_cache_writable_denied if {
	res := deny with input as {
		"kind": "SandboxTemplate",
		"metadata": {"name": "sumex-kata-template"},
		"spec": {
			"networkPolicy": {"egress": [{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]},
			"podTemplate": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"resources": _default_resources,
					"securityContext": _hardened_sc,
					"volumeMounts": [{"name": "offline-cache", "mountPath": "/var/cache/sumex-offline", "readOnly": false}],
				}],
				"volumes": [{"name": "offline-cache", "persistentVolumeClaim": {"claimName": "offline-pvc"}}],
			}},
		},
	}
	some m1 in res
	contains(m1, "volumeMount 'offline-cache' must set readOnly: true")
	some m2 in res
	contains(m2, "PVC volume 'offline-cache' must set persistentVolumeClaim.readOnly: true")
}

test_sandbox_env_vars_checked_by_rule_16 if {
	res := deny with input as {
		"kind": "SandboxTemplate",
		"metadata": {"name": "sumex-kata-template"},
		"spec": {
			"networkPolicy": {"egress": [{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]},
			"podTemplate": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"env": [
						{"name": "SUMEX_WORKER_SCCACHE_DIR", "value": "/var/cache/sccache"},
						{"name": "SUMEX_WORKER_CARGO_TARGET_SEED_PUBLISH_DIR", "value": "/var/cache/seed"},
					],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
			}},
		},
	}
	some m1 in res
	contains(m1, "--sccache-dir requires --sccache-read-only")
	some m2 in res
	contains(m2, "--cargo-target-seed-publish-dir")

	res_ok := deny with input as {
		"kind": "SandboxTemplate",
		"metadata": {"name": "sumex-kata-template"},
		"spec": {
			"networkPolicy": {"egress": [{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]},
			"podTemplate": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"env": [
						{"name": "SUMEX_WORKER_SCCACHE_DIR", "value": "/var/cache/sccache"},
						{"name": "SUMEX_WORKER_SCCACHE_READ_ONLY", "value": "true"},
					],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
			}},
		},
	}
	count(res_ok) == 0
}

test_worker_local_runner_requires_kernel_isolation if {
	res_missing := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-worker-warm", "labels": {"app.kubernetes.io/component": "worker-pool"}},
		"spec": {
			"replicas": 1,
			"template": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"args": ["--runner=local"],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
			}},
		},
	}
	some m1 in res_missing
	contains(m1, "--runner=local requires --kernel-isolation")

	res_off := deny with input as {
		"kind": "SandboxTemplate",
		"metadata": {"name": "sumex-kata-template"},
		"spec": {
			"networkPolicy": {"egress": [{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]},
			"podTemplate": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"args": ["--runner=local", "--kernel-isolation=off"],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
			}},
		},
	}
	some m2 in res_off
	contains(m2, "--runner=local requires --kernel-isolation")

	res_ok := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-worker-warm", "labels": {"app.kubernetes.io/component": "worker-pool"}},
		"spec": {
			"replicas": 1,
			"template": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"args": ["--runner=local", "--kernel-isolation=best-effort"],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
			}},
		},
	}
	count(res_ok) == 0
}

test_server_local_and_hybrid_runner_require_kernel_isolation_or_overlay if {
	res_local := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-control-plane"},
		"spec": {
			"replicas": 1,
			"template": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-server",
					"args": ["--runner=local"],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
			}},
		},
	}
	some m1 in res_local
	contains(m1, "--runner=local requires --kernel-isolation")

	res_hybrid_local := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-control-plane"},
		"spec": {
			"replicas": 1,
			"template": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-server",
					"args": ["--runner=hybrid"],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
			}},
		},
	}
	some m2 in res_hybrid_local
	contains(m2, "--runner=hybrid without --hybrid-local-backend=overlay")

	res_hybrid_overlay_ok := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-control-plane"},
		"spec": {
			"replicas": 1,
			"template": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-server",
					"args": ["--runner=hybrid", "--hybrid-local-backend=overlay"],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
			}},
		},
	}
	count(res_hybrid_overlay_ok) == 0

	res_local_isolated_ok := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-control-plane"},
		"spec": {
			"replicas": 1,
			"template": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-server",
					"args": ["--runner=local", "--kernel-isolation=best-effort"],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
			}},
		},
	}
	count(res_local_isolated_ok) == 0
}

test_sandbox_template_rejects_admin_auth_token if {
	res := deny with input as {
		"kind": "SandboxTemplate",
		"metadata": {"name": "sumex-kata-template"},
		"spec": {
			"networkPolicy": {"egress": [{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]},
			"podTemplate": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"env": [{"name": "SUMEX_AUTH_TOKEN", "valueFrom": {"secretKeyRef": {"name": "sumex-auth", "key": "auth-token"}}}],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
			}},
		},
	}
	some msg in res
	contains(msg, "SUMEX_AUTH_TOKEN")

	res_ok := deny with input as {
		"kind": "SandboxTemplate",
		"metadata": {"name": "sumex-kata-template"},
		"spec": {
			"networkPolicy": {"egress": [{"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]},
			"podTemplate": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"env": [{"name": "SUMEX_WORKER_AUTH_TOKEN", "valueFrom": {"secretKeyRef": {"name": "sumex-kata-auth", "key": "worker-auth-token"}}}],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
			}},
		},
	}
	count(res_ok) == 0
}

test_worker_pool_admin_auth_token_denied if {
	res := deny with input as {
		"apiVersion": "apps/v1",
		"kind": "Deployment",
		"metadata": {"name": "sumex-worker-warm", "labels": {"app.kubernetes.io/component": "worker-pool"}},
		"spec": {
			"replicas": 1,
			"template": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-worker",
					"env": [{"name": "SUMEX_AUTH_TOKEN", "valueFrom": {"secretKeyRef": {"name": "sumex-auth", "key": "auth-token"}}}],
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
			}},
		},
	}
	some msg in res
	contains(msg, "SUMEX_AUTH_TOKEN")
}

test_configmap_default_mode_0440_passes_and_0400_or_0666_denied if {
	res_ok := deny with input as {
		"apiVersion": "apps/v1",
		"kind": "Deployment",
		"metadata": {"name": "sumex-control-plane"},
		"spec": {
			"replicas": 1,
			"template": {"spec": {
				"automountServiceAccountToken": false,
				"containers": [{
					"name": "sumex-server",
					"resources": _default_resources,
					"securityContext": _hardened_sc,
				}],
				"volumes": [{
					"name": "sumex-config",
					"configMap": {"name": "sumex-cfg", "defaultMode": 288},
				}],
			}},
		},
	}
	count(res_ok) == 0

	res_400 := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-control-plane"},
		"spec": {
			"replicas": 1,
			"template": {"spec": {
				"containers": [{"name": "sumex-server", "securityContext": _hardened_sc}],
				"volumes": [{"name": "sumex-config", "configMap": {"defaultMode": 256}}],
			}},
		},
	}
	some msg_400 in res_400
	contains(msg_400, "group-read")

	res_666 := deny with input as {
		"kind": "Deployment",
		"metadata": {"name": "sumex-control-plane"},
		"spec": {
			"replicas": 1,
			"template": {"spec": {
				"containers": [{"name": "sumex-server", "securityContext": _hardened_sc}],
				"volumes": [{"name": "sumex-config", "configMap": {"defaultMode": 438}}],
			}},
		},
	}
	some msg_666 in res_666
	contains(msg_666, "world-writable")
}

test_control_plane_np_empty_pod_selector_denied_and_kata_exclusion_allowed if {
	res_empty := deny with input as {
		"kind": "NetworkPolicy",
		"metadata": {"name": "sumex-control-plane", "labels": {"app.kubernetes.io/component": "control-plane"}},
		"spec": {
			"policyTypes": ["Ingress"],
			"ingress": [{"from": [{"podSelector": {}}], "ports": [{"protocol": "TCP", "port": 8080}]}],
		},
	}
	some msg in res_empty
	contains(msg, "empty podSelector")

	res_ns_scoped := deny with input as {
		"kind": "NetworkPolicy",
		"metadata": {"name": "sumex-control-plane", "labels": {"app.kubernetes.io/component": "control-plane"}},
		"spec": {
			"policyTypes": ["Ingress"],
			"ingress": [{"from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "monitoring"}}, "podSelector": {}}], "ports": [{"protocol": "TCP", "port": 8080}]}],
		},
	}
	count(res_ns_scoped) == 0

	res_ok := deny with input as {
		"kind": "NetworkPolicy",
		"metadata": {"name": "sumex-control-plane", "labels": {"app.kubernetes.io/component": "control-plane"}},
		"spec": {
			"policyTypes": ["Ingress"],
			"ingress": [{"from": [{"podSelector": {"matchExpressions": [{"key": "app.kubernetes.io/component", "operator": "NotIn", "values": ["kata-pool"]}]}}], "ports": [{"protocol": "TCP", "port": 8080}]}],
		},
	}
	count(res_ok) == 0
}

test_worker_np_egress_imds_and_ip_family_hygiene if {
	res_v4_missing := deny with input as {
		"kind": "NetworkPolicy",
		"metadata": {"name": "sumex-worker-isolation", "labels": {"app.kubernetes.io/component": "worker-pool"}},
		"spec": {
			"policyTypes": ["Egress"],
			"egress": [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["169.254.169.254/32"]}}]}],
		},
	}
	some m1 in res_v4_missing
	contains(m1, "169.254.0.0/16")

	res_v6_missing := deny with input as {
		"kind": "NetworkPolicy",
		"metadata": {"name": "sumex-worker-isolation", "labels": {"app.kubernetes.io/component": "worker-pool"}},
		"spec": {
			"policyTypes": ["Egress"],
			"egress": [{"to": [{"ipBlock": {"cidr": "::/0"}}]}],
		},
	}
	some m2 in res_v6_missing
	contains(m2, "fd00:ec2::254/128")

	res_mixed := deny with input as {
		"kind": "NetworkPolicy",
		"metadata": {"name": "sumex-worker-isolation", "labels": {"app.kubernetes.io/component": "worker-pool"}},
		"spec": {
			"policyTypes": ["Egress"],
			"egress": [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["169.254.0.0/16", "fd00:ec2::254/128"]}}]}],
		},
	}
	some m3 in res_mixed
	contains(m3, "IPv4")

	res_mixed_v6 := deny with input as {
		"kind": "NetworkPolicy",
		"metadata": {"name": "sumex-worker-isolation", "labels": {"app.kubernetes.io/component": "worker-pool"}},
		"spec": {
			"policyTypes": ["Egress"],
			"egress": [{"to": [{"ipBlock": {"cidr": "::/0", "except": ["fd00:ec2::254/128", "169.254.0.0/16"]}}]}],
		},
	}
	some m4 in res_mixed_v6
	contains(m4, "IPv6")

	res_self_except := deny with input as {
		"kind": "NetworkPolicy",
		"metadata": {"name": "sumex-worker-isolation", "labels": {"app.kubernetes.io/component": "worker-pool"}},
		"spec": {
			"policyTypes": ["Egress"],
			"egress": [{"to": [{"ipBlock": {"cidr": "169.254.0.0/16", "except": ["169.254.0.0/16"]}}]}],
		},
	}
	some m5 in res_self_except
	contains(m5, "must not equal cidr")

	res_ok := deny with input as {
		"kind": "NetworkPolicy",
		"metadata": {"name": "sumex-worker-isolation", "labels": {"app.kubernetes.io/component": "worker-pool"}},
		"spec": {
			"policyTypes": ["Egress"],
			"egress": [{"to": [
				{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["169.254.0.0/16"]}},
				{"ipBlock": {"cidr": "::/0", "except": ["fd00:ec2::254/128"]}},
			]}],
		},
	}
	count(res_ok) == 0
}
