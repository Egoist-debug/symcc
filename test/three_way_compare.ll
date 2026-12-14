; RUN: llc %s -o /dev/null
; RUN: env SYMCC_STRICT_IR=1 %symcc %s -o %t
; RUN: rm -rf %t.output
; RUN: mkdir -p %t.output
; RUN: printf '\x01\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff' | env SYMCC_OUTPUT_DIR=%t.output %t 2>&1 | %filecheck %s
; RUN: cat %t.output/000000 | %t | FileCheck --check-prefix=SOLVED %s

declare i64 @read(i32, i8*, i64)
declare i32 @llvm.scmp.i32.i64(i64, i64)
declare i32 @llvm.ucmp.i32.i64(i64, i64)
declare i32 @puts(i8*)

@success = private unnamed_addr constant [4 x i8] c"yes\00"
@failure = private unnamed_addr constant [3 x i8] c"no\00"

define i32 @main() {
entry:
  %input = alloca [16 x i8]
  %start = getelementptr inbounds [16 x i8], [16 x i8]* %input, i64 0, i64 0
  %read_count = call i64 @read(i32 0, i8* %start, i64 16)
  %left_ptr = bitcast i8* %start to i64*
  %right_byte_ptr = getelementptr inbounds [16 x i8], [16 x i8]* %input, i64 0, i64 8
  %right_ptr = bitcast i8* %right_byte_ptr to i64*
  %left = load i64, i64* %left_ptr
  %right = load i64, i64* %right_ptr
  %signed_order = call i32 @llvm.scmp.i32.i64(i64 %left, i64 %right)
  %unsigned_order = call i32 @llvm.ucmp.i32.i64(i64 %left, i64 %right)
  %signed_less = icmp eq i32 %signed_order, -1
  %unsigned_greater = icmp eq i32 %unsigned_order, 1
  %matches = and i1 %signed_less, %unsigned_greater
  %message = select i1 %matches, i8* getelementptr inbounds ([4 x i8], [4 x i8]* @success, i64 0, i64 0), i8* getelementptr inbounds ([3 x i8], [3 x i8]* @failure, i64 0, i64 0)
  %printed = call i32 @puts(i8* %message)
  ret i32 0
}

; QSYM: New testcase
; ANY: no
; SOLVED: yes
