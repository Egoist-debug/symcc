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

// Regression test for unsigned overflow intrinsics (uadd/usub/umul with
// overflow) under the QSYM backend. Previously RuntimeCommon.cpp compared a
// 1-bit BitVec extract against _sym_build_true() (Z3 Bool sort), throwing an
// uncaught z3::exception ("Sorts (_ BitVec 1) and Bool are incompatible")
// during constraint solving.
//
// RUN: %symcc -O2 %s -o %t
// RUN: echo -ne "\x10\x00\x00\x00\x20\x00\x00\x00" | %t 2>&1 | %filecheck %s

#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
    uint32_t a = 0;
    uint32_t b = 0;
    if (read(STDIN_FILENO, &a, sizeof(a)) != sizeof(a) ||
        read(STDIN_FILENO, &b, sizeof(b)) != sizeof(b)) {
        fprintf(stderr, "Failed to read inputs\n");
        return 1;
    }

    uint32_t add_res = 0;
    uint32_t sub_res = 0;
    uint32_t mul_res = 0;

    int add_ovf = __builtin_add_overflow(a, b, &add_res);
    int sub_ovf = __builtin_sub_overflow(a, b, &sub_res);
    int mul_ovf = __builtin_mul_overflow(a, b, &mul_res);

    // Force real conditional branches on all three overflow booleans (and an
    // i1 comparison between two overflow booleans) so QSYM actively solves
    // each overflow predicate rather than folding them into branchless zexts.
    if (add_ovf) {
        fprintf(stderr, "add_ovf\n");
    } else {
        fprintf(stderr, "add_ok\n");
    }
    if (sub_ovf) {
        fprintf(stderr, "sub_ovf\n");
    } else {
        fprintf(stderr, "sub_ok\n");
    }
    if (mul_ovf) {
        fprintf(stderr, "mul_ovf\n");
    } else {
        fprintf(stderr, "mul_ok\n");
    }
    if (add_ovf < sub_ovf) {
        fprintf(stderr, "cmp_lt\n");
    } else {
        fprintf(stderr, "cmp_ge\n");
    }
    // SIMPLE: Trying to solve
    // QSYM: SMT
    // QSYM: New testcase
    // ANY-NOT: z3::exception
    // ANY-NOT: incompatible
    // ANY-NOT: QSYM Z3 exception
    // ANY: add_ok
    // ANY: sub_ovf
    // ANY: mul_ok
    // ANY: cmp_lt

    return 0;
}
