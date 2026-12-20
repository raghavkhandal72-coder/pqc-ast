// KyberSlash-class demo: secret-dependent division (variable-time).
#include <stdint.h>
int32_t decaps_divide(int32_t secret_coeff, int32_t denom) {
    return secret_coeff / denom;
}
int32_t secret_branch(int32_t secret_key_bit, int32_t a, int32_t b) {
    if (secret_key_bit) return a; else return b;
}
uint8_t secret_table_lookup(const uint8_t *table, uint32_t secret_index) {
    return table[secret_index & 255];
}
