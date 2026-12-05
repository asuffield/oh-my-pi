# Built-in bash capability entry points and aggregate capability groups.
#
# All CLI-specific helper rules and command tables live in
# `bash_capabilities_internal.rego` (`package omp.permissions.internal`) so they
# cannot collide with user or plugin rules in `package omp.permissions`.

package omp.permissions

import rego.v1

bash_command_capabilities contains [cmd.index, cap] if {
	some cmd in data.omp.permissions.internal.bash_commands
	cmd.name in data.omp.permissions.internal.core_cap_commands
	cap := data.omp.permissions.internal.cap_core_cmd(cmd.name, cmd.argv)
}

bash_command_capabilities contains [cmd.index, cap] if {
	some cmd in data.omp.permissions.internal.bash_commands
	cmd.name == "git"
	cap := data.omp.permissions.internal.cap_git_cmd(cmd.argv, cmd.glob_indices)
}

bash_command_capabilities contains [cmd.index, cap] if {
	some cmd in data.omp.permissions.internal.bash_commands
	cmd.name == "gh"
	cap := data.omp.permissions.internal.cap_gh_cmd(cmd.argv)
}

bash_command_capabilities contains [cmd.index, cap] if {
	some cmd in data.omp.permissions.internal.bash_commands
	cmd.name == "glab"
	cap := data.omp.permissions.internal.cap_glab_cmd(cmd.argv)
}

bash_command_capabilities contains [cmd.index, cap] if {
	some cmd in data.omp.permissions.internal.bash_commands
	cmd.name in {"go", "gofmt", "golangci-lint", "goimports", "gofumpt"}
	cap := data.omp.permissions.internal.cap_go_cmd(cmd.argv)
}

bash_command_capabilities contains [cmd.index, cap] if {
	some cmd in data.omp.permissions.internal.bash_commands
	cmd.name in {"cargo", "rustfmt", "rustup"}
	cap := data.omp.permissions.internal.cap_rust_cmd(cmd.argv)
}

bash_command_capabilities contains [cmd.index, cap] if {
	some cmd in data.omp.permissions.internal.bash_commands
	cmd.name in {"oxlint", "oxfmt", "tsc", "tsgo", "bun", "bunx", "npx", "node", "npm", "yarn"}
	cap := data.omp.permissions.internal.cap_js_cmd(cmd.name, cmd.argv, cmd.glob_indices)
}

bash_command_capabilities contains [cmd.index, cap] if {
	some cmd in data.omp.permissions.internal.bash_commands
	cmd.name in {"pytest", "pyright", "ruff", "python", "python3", "uv", "uvx"}
	cap := data.omp.permissions.internal.cap_python_cmd(cmd.name, cmd.argv, cmd.glob_indices)
}

bash_command_capabilities contains [cmd.index, cap] if {
	some cmd in data.omp.permissions.internal.bash_commands
	cmd.name == "docker"
	cap := data.omp.permissions.internal.cap_docker_cmd(cmd.argv)
}

bash_command_capabilities contains [cmd.index, cap] if {
	some cmd in data.omp.permissions.internal.bash_commands
	cmd.name in {"kubectl", "helm"}
	cap := data.omp.permissions.internal.cap_k8s_cmd(cmd.name, cmd.argv, cmd.glob_indices)
}

bash_command_capabilities contains [cmd.index, cap] if {
	some cmd in data.omp.permissions.internal.bash_commands
	cmd.name == "brew"
	cap := data.omp.permissions.internal.cap_brew_cmd(cmd.argv)
}

bash_command_capabilities contains [cmd.index, cap] if {
	some cmd in data.omp.permissions.internal.bash_commands
	cmd.name in {"ssh", "ssh-add", "ssh-keygen"}
	cap := data.omp.permissions.internal.cap_ssh_cmd(cmd.name, cmd.argv)
}

capability_groups["builtin.read"] contains cap if some cap in {
	"fs.read", "shell.read", "git.read", "gh.read", "glab.read",
	"docker.read", "k8s.read", "brew.read", "ssh.read",
}
capability_groups["builtin.check"] contains cap if some cap in {"go.check", "rust.check", "js.check", "python.check"}
capability_groups["builtin.secrets"] contains cap if some cap in {"gh.secrets", "glab.secrets", "js.secrets", "k8s.secrets"}
capability_groups["builtin.destructive"] contains cap if some cap in {"fs.delete", "git.destructive"}
capability_groups["builtin.remote_read"] contains cap if some cap in {"gh.read", "glab.read", "k8s.read", "net.dns"}
capability_groups["builtin.write"] contains cap if some cap in {"fs.write", "git.write"}
capability_groups["builtin.remote_write"] contains cap if some cap in {"git.push", "gh.write", "glab.write"}
