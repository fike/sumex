# SPDX-License-Identifier: Apache-2.0
package main

import rego.v1

# Normalize Dockerfile AST whether conftest passes [[...]] or [...] as input.
_instructions := flat if {
	is_array(input)
	count(input) > 0
	is_array(input[0])
	flat := input[0]
} else := flat if {
	is_array(input)
	flat := input
}

_is_dockerfile if {
	is_array(_instructions)
	count(_instructions) > 0
	some instr in _instructions
	instr.Cmd == "from"
}

_stage_alias(stage) := alias if {
	some instr in _instructions
	instr.Stage == stage
	instr.Cmd == "from"
	count(instr.Value) >= 3
	upper(instr.Value[1]) == "AS"
	alias := instr.Value[2]
}

_stage_parent_image(stage) := img if {
	some instr in _instructions
	instr.Stage == stage
	instr.Cmd == "from"
	img := instr.Value[0]
}

_stage_parent_stage(stage) := parent if {
	img := _stage_parent_image(stage)
	some instr in _instructions
	instr.Cmd == "from"
	count(instr.Value) >= 3
	upper(instr.Value[1]) == "AS"
	instr.Value[2] == img
	parent := instr.Stage
}

_stage_edges := {
	sprintf("%v", [s]): {sprintf("%v", [p]) | p := _stage_parent_stage(s)} |
	some instr in _instructions
	s := instr.Stage
}

_stage_ancestors(stage) := graph.reachable(_stage_edges, {sprintf("%v", [stage])})

_stage_own_last_user(stage) := usr if {
	indices := [idx | some idx, instr in _instructions; instr.Stage == stage; instr.Cmd == "user"]
	count(indices) > 0
	last_idx := max(indices)
	usr := _instructions[last_idx].Value[0]
}

_effective_user(stage) := usr if {
	anc := _stage_ancestors(stage)
	stages_with_user := [instr.Stage |
		some instr in _instructions
		instr.Cmd == "user"
		sprintf("%v", [instr.Stage]) in anc
	]
	count(stages_with_user) > 0
	usr := _stage_own_last_user(max(stages_with_user))
}

_stage_own_last_entrypoint(stage) := ep if {
	indices := [idx | some idx, instr in _instructions; instr.Stage == stage; instr.Cmd == "entrypoint"]
	count(indices) > 0
	last_idx := max(indices)
	ep := _instructions[last_idx].Value
}

_effective_entrypoint(stage) := ep if {
	anc := _stage_ancestors(stage)
	stages_with_ep := [instr.Stage |
		some instr in _instructions
		instr.Cmd == "entrypoint"
		sprintf("%v", [instr.Stage]) in anc
	]
	count(stages_with_ep) > 0
	ep := _stage_own_last_entrypoint(max(stages_with_ep))
}

_final_stage := max([instr.Stage | some instr in _instructions])

_target_stages contains _final_stage if {
	_is_dockerfile
}

_target_stages contains stage if {
	_is_dockerfile
	some instr in _instructions
	instr.Cmd == "from"
	stage := instr.Stage
	alias := _stage_alias(stage)
	startswith(alias, "runtime")
}

deny contains msg if {
	some stage in _target_stages
	usr := _effective_user(stage)
	usr in {"root", "0", "0:0"}
	msg := sprintf("Dockerfile stage %v must not run as '%s' (expected non-root USER 10001:10001)", [stage, usr])
}

deny contains msg if {
	some stage in _target_stages
	not _effective_user(stage)
	msg := sprintf("Dockerfile stage %v must declare a non-root USER", [stage])
}

deny contains msg if {
	some stage in _target_stages
	ep := _effective_entrypoint(stage)
	count(ep) < 2
	msg := sprintf("Dockerfile stage %v ENTRYPOINT %v must use '/usr/bin/tini -- ...' as PID 1", [stage, ep])
}

deny contains msg if {
	some stage in _target_stages
	ep := _effective_entrypoint(stage)
	count(ep) >= 2
	[ep[0], ep[1]] != ["/usr/bin/tini", "--"]
	msg := sprintf("Dockerfile stage %v ENTRYPOINT %v must start with ['/usr/bin/tini', '--']", [stage, ep])
}

deny contains msg if {
	some stage in _target_stages
	not _effective_entrypoint(stage)
	msg := sprintf("Dockerfile stage %v must define ENTRYPOINT ['/usr/bin/tini', '--', ...]", [stage])
}

# Forbid baking wildcard git safe.directory '*' into container system config.
deny contains msg if {
	_is_dockerfile
	some instr in _instructions
	instr.Cmd == "run"
	cmd := concat(" ", instr.Value)
	contains(cmd, "safe.directory")
	regex.match(`safe\.directory\s+['"]?\*['"]?`, cmd)
	msg := sprintf("Dockerfile stage %v RUN must not set wildcard git safe.directory '*'; pass per-command -c safe.directory=<path>", [instr.Stage])
}

# Docker Compose PID 1 tini, init, and privilege escalation guards.
deny contains msg if {
	input.services
	some name, svc in input.services
	object.get(svc, "init", false) != true
	msg := sprintf("docker-compose service '%s': must set init: true", [name])
}

deny contains msg if {
	input.services
	some name, svc in input.services
	not "no-new-privileges:true" in object.get(svc, "security_opt", [])
	msg := sprintf("docker-compose service '%s': security_opt must include 'no-new-privileges:true'", [name])
}

deny contains msg if {
	input.services
	some name, svc in input.services
	ep := svc.entrypoint
	[ep[0], ep[1]] != ["/usr/bin/tini", "--"]
	msg := sprintf("docker-compose service '%s': custom entrypoint must start with ['/usr/bin/tini', '--']", [name])
}
