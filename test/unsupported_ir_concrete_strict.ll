; RUN: llc %s -o /dev/null
; RUN: env SYMCC_STRICT_IR=1 %symcc -S -emit-llvm %s -o /dev/null 2> %t.err
; RUN: not grep -F "SymCC strict IR:" %t.err

target triple = "x86_64-pc-linux-gnu"

declare i32 @llvm.vector.reduce.add.v4i32(<4 x i32>)

define i32 @main() {
entry:
  %vector = insertelement <4 x i32> zeroinitializer, i32 7, i32 0
  %value = call i32 @llvm.vector.reduce.add.v4i32(<4 x i32> %vector)
  ret i32 %value
}
