#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_randomization.sh"

original=(100 250 500 1000 10000)
mapfile -t first_order < <(experiment_seeded_shuffle 11 "${original[@]}")
mapfile -t repeated_order < <(experiment_seeded_shuffle 11 "${original[@]}")
mapfile -t other_order < <(experiment_seeded_shuffle 12 "${original[@]}")

[ "${first_order[*]}" = "${repeated_order[*]}" ] || {
	printf 'ASSERT FAIL: seeded randomization is not reproducible\n' >&2
	exit 1
}
[ "$(printf '%s\n' "${first_order[@]}" | sort -n | paste -sd, -)" = \
	"$(printf '%s\n' "${original[@]}" | sort -n | paste -sd, -)" ] || {
	printf 'ASSERT FAIL: timeout randomization lost or duplicated a condition\n' >&2
	exit 1
}
[ "${first_order[*]}" != "${other_order[*]}" ] || {
	printf 'ASSERT FAIL: changing the random seed did not change timeout order\n' >&2
	exit 1
}

printf 'PASS: seeded timeout and seed-class order randomization\n'
