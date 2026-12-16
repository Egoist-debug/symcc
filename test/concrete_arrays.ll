; This file is part of SymCC.
;
; SymCC is free software: you can redistribute it and/or modify it under the
; terms of the GNU General Public License as published by the Free Software
; Foundation, either version 3 of the License, or (at your option) any later
; version.
;
; SymCC is distributed in the hope that it will be useful, but WITHOUT ANY
; WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
; A PARTICULAR PURPOSE. See the GNU General Public License for more details.
;
; You should have received a copy of the GNU General Public License along with
; SymCC. If not, see <https://www.gnu.org/licenses/>.

; Verify that SymCC creates valid, semantics-preserving symbolic expressions
; for LLVM ArrayType SSA aggregates (poison, undef, zeroinitializer, constant
; arrays, non-constant SSA arrays, arrays of pointers, and nested
; struct/array aggregates) at both -O0 and -O2. On AArch64 at -O1/-O2, Clang
; lowers small by-value structs (e.g., 16-byte pairs) to [2 x i64] or [2 x ptr]
; with `insertvalue [2 x ...] poison, ...`, which previously fell through
; Symbolizer::createValueExpression() into llvm_unreachable and corrupted IR
; before InstCombinePass.

; RUN: llc %s -o /dev/null
; RUN: %symcc -O0 %s -o %t_o0
; RUN: env SYMCC_MEMORY_INPUT=1 %t_o0 2>&1 | %filecheck %s
; RUN: %symcc -O2 %s -o %t_o2
; RUN: env SYMCC_MEMORY_INPUT=1 %t_o2 2>&1 | %filecheck %s

%padded_elem = type { i8, i32 }
%struct_with_array = type { i8, [2 x i32] }

@solved = global i1 1
@hit_branch = global i32 0
@solved_msg = private unnamed_addr constant [7 x i8] c"solved\00"

define void @test_case_handler(ptr %data, i64 %data_length) {
  %correct_length = icmp eq i64 %data_length, 4
  br i1 %correct_length, label %check_data, label %failed

check_data:
  %value = load i32, ptr %data
  %correct_value = icmp eq i32 %value, 42
  br i1 %correct_value, label %all_good, label %failed

all_good:
  store i1 1, ptr @solved
  %printed = call i32 @puts(ptr @solved_msg)
  ret void

failed:
  store i1 0, ptr @solved
  ret void
}

define i64 @use_pair_array([2 x i64] %pair) noinline optnone {
  %a = extractvalue [2 x i64] %pair, 0
  %b = extractvalue [2 x i64] %pair, 1
  %sum = add i64 %a, %b
  ret i64 %sum
}

define ptr @use_ptr_array([2 x ptr] %pair) noinline optnone {
  %p = extractvalue [2 x ptr] %pair, 1
  ret ptr %p
}

define i32 @store_and_read_array([2 x i32] %arr) noinline optnone {
  %mem = alloca [2 x i32]
  store [2 x i32] %arr, ptr %mem
  %val = load i32, ptr %mem
  ret i32 %val
}

define i32 @store_and_read_nested(%struct_with_array %agg) noinline optnone {
  %mem = alloca %struct_with_array
  store %struct_with_array %agg, ptr %mem
  %elem0_ptr = getelementptr inbounds %struct_with_array, ptr %mem, i64 0, i32 1, i64 0
  %val = load i32, ptr %elem0_ptr
  ret i32 %val
}

define i32 @main(i32 %argc, ptr %argv) {
  call void @symcc_set_test_case_handler(ptr @test_case_handler)
  ; SIMPLE: Warning: test-case handlers

  %sym_mem = alloca i32
  store i32 1, ptr %sym_mem
  call void @symcc_make_symbolic(ptr %sym_mem, i64 4)
  %sym32 = load i32, ptr %sym_mem
  %sym64 = zext i32 %sym32 to i64

  ; 1. AArch64-style [2 x i64] built from poison (both concrete-then-symbolic
  ;    and symbolic-then-concrete, exercising runtime createValueExpression on
  ;    non-constant SSA arrays).
  %concrete_mem = alloca i64
  store i64 17, ptr %concrete_mem
  %concrete64 = load volatile i64, ptr %concrete_mem

  %arr_c0 = insertvalue [2 x i64] poison, i64 %concrete64, 0
  %arr_c0_s1 = insertvalue [2 x i64] %arr_c0, i64 %sym64, 1
  %sum1 = call i64 @use_pair_array([2 x i64] %arr_c0_s1)

  %arr_s0 = insertvalue [2 x i64] poison, i64 %sym64, 0
  %arr_s0_c1 = insertvalue [2 x i64] %arr_s0, i64 %concrete64, 1
  %sum2 = call i64 @use_pair_array([2 x i64] %arr_s0_c1)

  ; 2. AArch64-style [2 x ptr] built from poison.
  %ptr_slot = alloca ptr
  store ptr %sym_mem, ptr %ptr_slot
  %concrete_ptr = load volatile ptr, ptr %ptr_slot
  %sym_ptr = inttoptr i64 %sym64 to ptr
  %parr0 = insertvalue [2 x ptr] poison, ptr %concrete_ptr, 0
  %parr1 = insertvalue [2 x ptr] %parr0, ptr %sym_ptr, 1
  %pout = call ptr @use_ptr_array([2 x ptr] %parr1)

  ; 3. Zero-initialized array and padded array of structs.
  %zarr = insertvalue [2 x i32] zeroinitializer, i32 %sym32, 1
  %zext0 = extractvalue [2 x i32] %zarr, 0

  %padded_arr = insertvalue [2 x %padded_elem] undef, i32 %sym32, 1, 1
  %padded_extract = extractvalue [2 x %padded_elem] %padded_arr, 1, 1

  ; 4. Nested array inside struct and ConstantDataArray [2 x i32], verified via
  ;    memory round-trip and QSYM solving (%sym32 == 42).
  %nested_val = insertvalue %struct_with_array { i8 3, [2 x i32] [i32 42, i32 9] }, i8 7, 0
  %nested_sym = insertvalue %struct_with_array %nested_val, i32 %sym32, 1, 1
  %elem0 = call i32 @store_and_read_nested(%struct_with_array %nested_sym)

  %arr_const = insertvalue [2 x i32] [i32 42, i32 7], i32 %sym32, 1
  %loaded_42 = call i32 @store_and_read_array([2 x i32] %arr_const)

  %eq_const = icmp eq i32 %loaded_42, %sym32
  %eq_nested = icmp eq i32 %elem0, %sym32
  %both_eq = and i1 %eq_const, %eq_nested
  br i1 %both_eq, label %branch_hit, label %done
  ; QSYM: SMT
  ; QSYM: solved

branch_hit:
  store volatile i32 1, ptr @hit_branch
  br label %done

done:
  %sink_mem = alloca i64
  %pout_int = ptrtoint ptr %pout to i64
  %keep1 = add i64 %sum1, %sum2
  %keep2 = add i64 %keep1, %pout_int
  %keep3 = zext i32 %zext0 to i64
  %keep4 = zext i32 %padded_extract to i64
  %keep5 = add i64 %keep2, %keep3
  %keep6 = add i64 %keep5, %keep4
  store volatile i64 %keep6, ptr %sink_mem

  %ok = load i1, ptr @solved
  %ret = select i1 %ok, i32 0, i32 1
  ret i32 %ret
}

declare i32 @puts(ptr)
declare void @symcc_make_symbolic(ptr, i64)
declare void @symcc_set_test_case_handler(ptr)
