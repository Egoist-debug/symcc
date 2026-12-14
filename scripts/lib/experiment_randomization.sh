#!/usr/bin/env bash

experiment_seeded_shuffle() {
	local seed="$1"
	shift
	local index swap_index value
	local -a entries=("$@")

	RANDOM=$((seed % 32768))
	for ((index = ${#entries[@]} - 1; index > 0; index--)); do
		swap_index=$((RANDOM % (index + 1)))
		value="${entries[$index]}"
		entries[$index]="${entries[$swap_index]}"
		entries[$swap_index]="$value"
	done
	printf '%s\n' "${entries[@]}"
}
