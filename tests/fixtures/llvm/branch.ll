; Hand-written minimal IR: secret-dependent conditional branch.
define i32 @choose(i32 %secret_flag, i32 %a, i32 %b) {
entry:
  %cond = icmp ne i32 %secret_flag, 0
  br i1 %cond, label %then, label %else
then:
  ret i32 %a
else:
  ret i32 %b
}
