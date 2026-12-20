; Provenance: generated 2026-12-20 with: clang -O1 -S -emit-llvm -fno-discard-value-names kyberslash.c
; Source: tests/fixtures/llvm/kyberslash.c (KyberSlash-class secret division demo)
; ModuleID = '/tmp/kyberslash.c'
source_filename = "/tmp/kyberslash.c"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

; Function Attrs: mustprogress nofree norecurse nosync nounwind willreturn memory(none) uwtable
define dso_local noundef i32 @decaps_divide(i32 noundef %secret_coeff, i32 noundef %denom) local_unnamed_addr #0 {
entry:
  %div = sdiv i32 %secret_coeff, %denom
  ret i32 %div
}

; Function Attrs: mustprogress nofree norecurse nosync nounwind willreturn memory(none) uwtable
define dso_local noundef i32 @secret_branch(i32 noundef %secret_key_bit, i32 noundef %a, i32 noundef %b) local_unnamed_addr #0 {
entry:
  %tobool.not = icmp eq i32 %secret_key_bit, 0
  %b.a = select i1 %tobool.not, i32 %b, i32 %a
  ret i32 %b.a
}

; Function Attrs: mustprogress nofree norecurse nosync nounwind willreturn memory(argmem: read) uwtable
define dso_local zeroext i8 @secret_table_lookup(ptr nofree noundef readonly captures(none) %table, i32 noundef %secret_index) local_unnamed_addr #1 {
entry:
  %and = and i32 %secret_index, 255
  %idxprom = zext nneg i32 %and to i64
  %arrayidx = getelementptr inbounds nuw i8, ptr %table, i64 %idxprom
  %0 = load i8, ptr %arrayidx, align 1, !tbaa !9
  ret i8 %0
}

attributes #0 = { mustprogress nofree norecurse nosync nounwind willreturn memory(none) uwtable "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { mustprogress nofree norecurse nosync nounwind willreturn memory(argmem: read) uwtable "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }

!llvm.module.flags = !{!0, !1, !2}
!llvm.ident = !{!3}
!llvm.errno.tbaa = !{!4}

!0 = !{i32 8, !"PIC Level", i32 2}
!1 = !{i32 7, !"PIE Level", i32 2}
!2 = !{i32 7, !"uwtable", i32 2}
!3 = !{!"Ubuntu clang version 23.1.8 (++20261201074025+07d1eed783f3-1~exp1~20261201194036.104)"}
!4 = !{!5, !6, i64 0}
!5 = !{!"__libc_errno", !6, i64 0}
!6 = !{!"int", !7, i64 0}
!7 = !{!"omnipotent char", !8, i64 0}
!8 = !{!"Simple C/C++ TBAA"}
!9 = !{!7, !7, i64 0}
