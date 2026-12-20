// Provenance: compiled with
//   clang -O1 -S -emit-llvm -fno-discard-value-names interproc.c
// Secret enters caller, is passed to helper that divides by it.
__attribute__((noinline)) int helper_divide(int coeff, int denom) {
    return coeff / denom;
}
__attribute__((noinline)) int helper_clean(int coeff, int denom) {
    return coeff * denom;
}
int decaps_entry(int secret_coeff, int denom) {
    return helper_divide(secret_coeff, denom);
}
int clean_entry(int public_coeff, int denom) {
    return helper_clean(public_coeff, denom);
}
