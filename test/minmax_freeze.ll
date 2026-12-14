; RUN: llc %s -o /dev/null
; RUN: %symcc %s -o %t
; RUN: echo -ne "\x09\x0c\xf4\x0c" | %t 2>&1 | %filecheck %s

target triple = "x86_64-pc-linux-gnu"

define i32 @main() {
entry:
  %buffer = alloca [4 x i8]
  %buffer_start = getelementptr inbounds [4 x i8], [4 x i8]* %buffer, i64 0, i64 0
  %bytes_read = call i64 @read(i32 0, i8* %buffer_start, i64 4)
  %byte0_pointer = getelementptr inbounds [4 x i8], [4 x i8]* %buffer, i64 0, i64 0
  %byte1_pointer = getelementptr inbounds [4 x i8], [4 x i8]* %buffer, i64 0, i64 1
  %byte2_pointer = getelementptr inbounds [4 x i8], [4 x i8]* %buffer, i64 0, i64 2
  %byte3_pointer = getelementptr inbounds [4 x i8], [4 x i8]* %buffer, i64 0, i64 3
  %byte0 = load i8, i8* %byte0_pointer
  %byte1 = load i8, i8* %byte1_pointer
  %byte2 = load i8, i8* %byte2_pointer
  %byte3 = load i8, i8* %byte3_pointer
  %frozen = freeze i8 %byte0
  %minimum_unsigned = call i8 @llvm.umin.i8(i8 %frozen, i8 10)
  %maximum_unsigned = call i8 @llvm.umax.i8(i8 %byte1, i8 10)
  %minimum_signed = call i8 @llvm.smin.i8(i8 %byte2, i8 -10)
  %maximum_signed = call i8 @llvm.smax.i8(i8 %byte3, i8 10)
  %matches_umin = icmp eq i8 %minimum_unsigned, 7
  %matches_umax = icmp eq i8 %maximum_unsigned, 12
  %matches_smin = icmp eq i8 %minimum_signed, -12
  %matches_smax = icmp eq i8 %maximum_signed, 12
  %matches_umin_umax = and i1 %matches_umin, %matches_umax
  %matches_smin_smax = and i1 %matches_smin, %matches_smax
  %matches = and i1 %matches_umin_umax, %matches_smin_smax
  %message = select i1 %matches, i8* getelementptr inbounds ([4 x i8], [4 x i8]* @success, i64 0, i64 0), i8* getelementptr inbounds ([3 x i8], [3 x i8]* @failure, i64 0, i64 0)
  %printed = call i32 @puts(i8* %message)
  ret i32 0
}

@success = private unnamed_addr constant [4 x i8] c"yes\00"
@failure = private unnamed_addr constant [3 x i8] c"no\00"

declare i64 @read(i32, i8*, i64)
declare i8 @llvm.umin.i8(i8, i8)
declare i8 @llvm.umax.i8(i8, i8)
declare i8 @llvm.smin.i8(i8, i8)
declare i8 @llvm.smax.i8(i8, i8)
declare i32 @puts(i8*)

; QSYM: New testcase
; ANY: no
