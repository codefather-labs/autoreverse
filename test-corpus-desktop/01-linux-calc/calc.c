#include <stdint.h>
#include <stdio.h>

__attribute__((noinline))
uint32_t calc_add(uint32_t a, uint32_t b) {
    return a + b;
}

__attribute__((noinline))
uint32_t calc_fib(uint32_t n) {
    uint32_t prev = 0;
    uint32_t curr = 1;
    uint32_t i = 0;
    if (n == 0) {
        return 0;
    }
    for (i = 1; i < n; i++) {
        uint32_t next = prev + curr;
        prev = curr;
        curr = next;
    }
    return curr;
}

__attribute__((noinline))
uint32_t calc_checksum(uint32_t seed, uint32_t count) {
    uint32_t acc = seed;
    uint32_t i = 0;
    for (i = 1; i <= count; i++) {
        acc = (acc * 31u) + i;
    }
    return acc;
}

int main(void) {
    uint32_t sum = calc_add(19u, 23u);
    uint32_t fib10 = calc_fib(10u);
    uint32_t chk = calc_checksum(7u, 5u);
    printf("ADD=%u\nFIB=%u\nCHK=%u\n", sum, fib10, chk);
    return 0;
}
