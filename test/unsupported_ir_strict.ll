; Verify unsupported input-relevant IR warns and continues by default, while
; strict mode rejects it for explicit compiler diagnostics.
; RUN: llc %s -o /dev/null
; RUN: env -u SYMCC_STRICT_IR %symcc -S -emit-llvm %s -o /dev/null 2> %t.err
; RUN: grep -F "Warning: unknown LLVM instruction in function main:" %t.err
; RUN: grep -F "insertelement" %t.err
; RUN: not env SYMCC_STRICT_IR=1 %symcc -S -emit-llvm %s -o /dev/null 2>&1 | %filecheck %s

target triple = "x86_64-pc-linux-gnu"

declare i64 @read(i32, i8*, i64)
declare i32 @llvm.vector.reduce.add.v4i32(<4 x i32>)

define i32 @main() {
entry:
  %buffer = alloca i8
  %bytes_read = call i64 @read(i32 0, i8* %buffer, i64 1)
  %input = load i8, i8* %buffer
  %wide = zext i8 %input to i32
  %vector = insertelement <4 x i32> zeroinitializer, i32 %wide, i32 0
  %value = call i32 @llvm.vector.reduce.add.v4i32(<4 x i32> %vector)
  %matches = icmp eq i32 %value, 7
  br i1 %matches, label %success, label %failure

success:
  ret i32 0

failure:
  ret i32 1
}

; QSYM: SymCC strict IR: unknown LLVM instruction in function main
; QSYM-SAME: insertelement
