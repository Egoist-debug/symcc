#!/usr/bin/env bash

experiment_load_allowed_cpus() {
	local taskset_bin="${TASKSET_BIN:-$(command -v taskset || true)}"
	[ -n "$taskset_bin" ] || {
		printf 'ERROR: taskset is required for equal-wall CPU affinity\n' >&2
		return 1
	}

	local affinity_output cpu_list token start end cpu
	affinity_output="$("$taskset_bin" -pc "$1" 2>/dev/null)" || return 1
	cpu_list="${affinity_output##*: }"
	EXPERIMENT_ALLOWED_CPUS=()
	IFS=',' read -r -a affinity_tokens <<<"$cpu_list"
	for token in "${affinity_tokens[@]}"; do
		if [[ "$token" == *-* ]]; then
			start="${token%-*}"
			end="${token#*-}"
			for ((cpu = start; cpu <= end; cpu++)); do
				EXPERIMENT_ALLOWED_CPUS+=("$cpu")
			done
		else
			EXPERIMENT_ALLOWED_CPUS+=("$token")
		fi
	done
}

experiment_cpu_pair() {
	local pair_index="$1"
	local first_index=$((pair_index * 2))
	local second_index=$((first_index + 1))
	if [ "$second_index" -ge "${#EXPERIMENT_ALLOWED_CPUS[@]}" ]; then
		return 1
	fi
	printf '%s,%s\n' \
		"${EXPERIMENT_ALLOWED_CPUS[$first_index]}" \
		"${EXPERIMENT_ALLOWED_CPUS[$second_index]}"
}
