# SPDX-License-Identifier: Apache-2.0
package main

import rego.v1

_hardened_sc := {
	"privileged": false,
	"allowPrivilegeEscalation": false,
	"readOnlyRootFilesystem": true,
	"runAsNonRoot": true,
	"runAsUser": 10001,
	"capabilities": {"drop": ["ALL"]},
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
				"containers": [{"name": "sumex-worker", "securityContext": _hardened_sc}],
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
