; Hand-written constant-time style IR: masked arithmetic, public division,
; public table index. Must produce zero findings.
define i32 @ct_mask(i32 %secret_value, i32 %mask) {
entry:
  %masked = and i32 %secret_value, %mask
  %shifted = shl i32 %masked, 1
  ret i32 %shifted
}
define i32 @public_div(i32 %public_len, i32 %public_chunk) {
entry:
  %q = udiv i32 %public_len, %public_chunk
  ret i32 %q
}
define i8 @public_lookup(ptr %table, i64 %public_index) {
entry:
  %p = getelementptr inbounds i8, ptr %table, i64 %public_index
  %v = load i8, ptr %p, align 1
  ret i8 %v
}
