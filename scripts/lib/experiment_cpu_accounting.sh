#!/usr/bin/env bash

experiment_cpu_accounting_detect_backend() {
	if [ -n "${EXPERIMENT_CPU_BACKEND_OVERRIDE:-}" ]; then
		printf '%s\n' "$EXPERIMENT_CPU_BACKEND_OVERRIDE"
		return 0
	fi
	if [ -r /sys/fs/cgroup/cgroup.controllers ] && [ -r /proc/self/cgroup ]; then
		local cg_rel cg_parent test_dir
		cg_rel="$(awk -F: '$1 == "0" { print $3; exit }' /proc/self/cgroup)"
		cg_parent="/sys/fs/cgroup${cg_rel}"
		if [ -w "$cg_parent" ]; then
			test_dir="$cg_parent/.symcc_probe_$$"
			if mkdir "$test_dir" 2>/dev/null; then
				if [ -r "$test_dir/cpu.stat" ]; then
					rmdir "$test_dir" 2>/dev/null || true
					printf 'cgroup_v2\n'
					return 0
				fi
				rmdir "$test_dir" 2>/dev/null || true
			fi
		fi
	fi
	printf 'proc_tree_rusage\n'
}

experiment_cpu_cgroup_create() {
	local label="$1"
	local cg_rel cg_parent cg_dir
	cg_rel="$(awk -F: '$1 == "0" { print $3; exit }' /proc/self/cgroup)"
	cg_parent="/sys/fs/cgroup${cg_rel}"
	cg_dir="$cg_parent/symcc_${label}_$$_${RANDOM}"
	mkdir -p "$cg_dir" 2>/dev/null || return 1
	printf '%s\n' "$cg_dir"
}

experiment_cpu_cgroup_attach() {
	local cg_dir="$1"
	local pid="$2"
	[ -n "$cg_dir" ] && [ -w "$cg_dir/cgroup.procs" ] || return 1
	printf '%s\n' "$pid" >"$cg_dir/cgroup.procs" 2>/dev/null
}

experiment_cpu_cgroup_read_sec() {
	local cg_dir="$1"
	if [ -z "$cg_dir" ] || [ ! -r "$cg_dir/cpu.stat" ]; then
		printf '0.000\n'
		return 0
	fi
	awk '$1 == "usage_usec" { printf "%.3f\n", $2 / 1000000.0; found=1; exit } END { if (!found) print "0.000" }' "$cg_dir/cpu.stat"
}

experiment_cpu_cgroup_cleanup() {
	local cg_dir="$1"
	[ -n "$cg_dir" ] && [ -d "$cg_dir" ] && rmdir "$cg_dir" 2>/dev/null || true
}

# Compute instantaneous cumulative CPU seconds (utime+stime+cutime+cstime) across root_pid
# and all live descendants in a single /proc pass (no double counting, captures unwaited persistent children).
experiment_proc_tree_cpu_sec() {
	local root_pid="$1"
	[ -n "$root_pid" ] && kill -0 "$root_pid" 2>/dev/null || {
		printf '0.000\n'
		return 0
	}
	local clk_tck
	clk_tck="$(getconf CLK_TCK 2>/dev/null || echo 100)"
	awk -v root="$root_pid" -v hz="$clk_tck" '
	BEGIN {
		total_ticks = 0
	}
	{
		line = $0
		# Extract pid before first space and strip up to the last ") "
		sp = index(line, " ")
		if (sp <= 1) next
		pid = substr(line, 1, sp - 1)
		if (pid !~ /^[0-9]+$/) next
		if (sub(/^.*\) /, "", line) != 1) next
		n = split(line, f, " ")
		if (n < 15) next
		ppid[pid] = f[2]
		ticks[pid] = f[12] + f[13] + f[14] + f[15]
		seen[pid] = 1
	}
	END {
		if (!(root in seen)) {
			printf "0.000\n"
			exit 0
		}
		in_tree[root] = 1
		changed = 1
		while (changed) {
			changed = 0
			for (p in seen) {
				if (!(p in in_tree) && (ppid[p] in in_tree)) {
					in_tree[p] = 1
					changed = 1
				}
			}
		}
		for (p in in_tree) {
			total_ticks += ticks[p]
		}
		printf "%.3f\n", total_ticks / hz
	}' /proc/[0-9]*/stat 2>/dev/null || printf '0.000\n'
}

experiment_float_max() {
	awk -v a="${1:-0}" -v b="${2:-0}" 'BEGIN { printf "%.3f\n", (a >= b ? a : b) }'
}
