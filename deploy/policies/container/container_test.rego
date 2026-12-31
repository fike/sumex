# SPDX-License-Identifier: Apache-2.0
package main

import rego.v1

test_dockerfile_tini_and_nonroot_passes if {
	res := deny with input as [[
		{"Cmd": "from", "Stage": 0, "Value": ["debian:bookworm-slim", "AS", "runtime-base"]},
		{"Cmd": "user", "Stage": 0, "Value": ["10001:10001"]},
		{"Cmd": "entrypoint", "Stage": 0, "Value": ["/usr/bin/tini", "--", "/usr/local/bin/sumex-worker"]},
		{"Cmd": "from", "Stage": 1, "Value": ["runtime-base", "AS", "runtime"]},
	]]
	count(res) == 0
}

test_dockerfile_missing_tini_denied if {
	res := deny with input as [[
		{"Cmd": "from", "Stage": 0, "Value": ["debian:bookworm-slim", "AS", "runtime"]},
		{"Cmd": "user", "Stage": 0, "Value": ["10001:10001"]},
		{"Cmd": "entrypoint", "Stage": 0, "Value": ["/usr/local/bin/sumex-server"]},
	]]
	some msg in res
	contains(msg, "tini")
}

test_dockerfile_root_user_denied if {
	res := deny with input as [[
		{"Cmd": "from", "Stage": 0, "Value": ["debian:bookworm-slim", "AS", "runtime-base"]},
		{"Cmd": "user", "Stage": 0, "Value": ["10001:10001"]},
		{"Cmd": "entrypoint", "Stage": 0, "Value": ["/usr/bin/tini", "--", "/usr/local/bin/sumex-worker"]},
		{"Cmd": "from", "Stage": 1, "Value": ["runtime-base", "AS", "runtime"]},
		{"Cmd": "user", "Stage": 1, "Value": ["root"]},
	]]
	some msg in res
	contains(msg, "root")
}

test_dockerfile_runtime_variant_left_as_root_denied if {
	res := deny with input as [[
		{"Cmd": "from", "Stage": 0, "Value": ["debian:bookworm-slim", "AS", "runtime-base"]},
		{"Cmd": "user", "Stage": 0, "Value": ["10001:10001"]},
		{"Cmd": "entrypoint", "Stage": 0, "Value": ["/usr/bin/tini", "--", "/usr/local/bin/sumex-worker"]},
		{"Cmd": "from", "Stage": 1, "Value": ["runtime-base", "AS", "runtime-polyglot"]},
		{"Cmd": "user", "Stage": 1, "Value": ["root"]},
		{"Cmd": "from", "Stage": 2, "Value": ["runtime-base", "AS", "runtime"]},
	]]
	some msg in res
	contains(msg, "stage 1")
}

test_compose_valid_service_passes if {
	res := deny with input as {
		"services": {
			"sumex-server": {
				"init": true,
				"security_opt": ["no-new-privileges:true"],
			},
			"sumex-worker": {
				"init": true,
				"security_opt": ["no-new-privileges:true"],
				"entrypoint": ["/usr/bin/tini", "--", "/bin/sh", "-ec", "exec /usr/local/bin/sumex-worker"],
			},
		},
	}
	count(res) == 0
}

test_compose_missing_tini_entrypoint_denied if {
	res := deny with input as {
		"services": {
			"sumex-worker": {
				"init": true,
				"security_opt": ["no-new-privileges:true"],
				"entrypoint": ["/bin/sh", "-c", "exec /usr/local/bin/sumex-worker"],
			},
		},
	}
	some msg in res
	contains(msg, "tini")
}

test_dockerfile_wildcard_safe_directory_denied if {
	res := deny with input as [[
		{"Cmd": "from", "Stage": 0, "Value": ["debian:bookworm-slim", "AS", "runtime"]},
		{"Cmd": "run", "Stage": 0, "Value": ["git config --system --add safe.directory '*'"]},
		{"Cmd": "user", "Stage": 0, "Value": ["10001:10001"]},
		{"Cmd": "entrypoint", "Stage": 0, "Value": ["/usr/bin/tini", "--", "/usr/local/bin/sumex-server"]},
	]]
	some msg in res
	contains(msg, "safe.directory")
}
