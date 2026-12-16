// This file is part of SymCC.
//
// SymCC is free software: you can redistribute it and/or modify it under the
// terms of the GNU General Public License as published by the Free Software
// Foundation, either version 3 of the License, or (at your option) any later
// version.
//
// SymCC is distributed in the hope that it will be useful, but WITHOUT ANY
// WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
// A PARTICULAR PURPOSE. See the GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along with
// SymCC. If not, see <https://www.gnu.org/licenses/>.

// Regression test for passing 16-byte structs by value at -O2. On AArch64,
// Clang lowers these arguments to [2 x i64] / [2 x ptr] and SROA/InstCombine
// constructs them via `insertvalue [2 x ...] poison, ...`.
//
// RUN: %symcc -O2 %s -o %t
// RUN: echo -ne "\x05\x00\x00\x00\x00\x00\x00\x00" | %t 2>&1 | %filecheck %s

#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

struct timeval_like {
    int64_t sec;
    int64_t usec;
};

struct ptr_pair {
    void *first;
    void *second;
};

__attribute__((noinline))
static int check_timeval(struct timeval_like tv) {
    if (tv.sec == 42 && tv.usec == 7) {
        return 1;
    }
    return 0;
}

__attribute__((noinline))
static int check_ptrs(struct ptr_pair p, void *target) {
    return p.first == target || p.second == target;
}

int main(void) {
    int64_t x = 0;
    if (read(STDIN_FILENO, &x, sizeof(x)) != sizeof(x)) {
        fprintf(stderr, "Failed to read x\n");
        return 1;
    }

    struct timeval_like tv;
    tv.sec = x;
    tv.usec = 7;

    fprintf(stderr, "%s\n", check_timeval(tv) ? "hit" : "miss");
    // SIMPLE: Trying to solve
    // QSYM: SMT
    // QSYM: New testcase
    // ANY: miss

    int anchor = 0;
    struct ptr_pair pp = {(void *)(uintptr_t)x, &anchor};
    fprintf(stderr, "%s\n", check_ptrs(pp, &anchor) ? "same" : "diff");
    // ANY: same

    return 0;
}
