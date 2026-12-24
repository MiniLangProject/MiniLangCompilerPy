#include <stdint.h>
#include <stddef.h>

int32_t nine(int32_t a, uint32_t b, int64_t c, uint64_t d, size_t e,
             const char *f, int32_t g, int32_t h, unsigned char *output) {
    if (a != -11 || b != 4000000000U || c != -33 || d != 44 || e != 55 ||
        !f || f[0] != 'f' || f[1] || g != 77 || h != -88 || !output)
        return 99;
    output[0] = 123;
    return -40;
}
void *table(void) {
    static int32_t (*entries[])(int32_t, uint32_t, int64_t, uint64_t, size_t,
                               const char *, int32_t, int32_t, unsigned char *) = {nine};
    return entries;
}
int32_t invoke2(int32_t (*cb)(void *, void *)) { return cb((void *)11, (void *)22); }
int64_t invoke6(int64_t (*cb)(void *, uint32_t, void *, void *, void *, void *)) {
    return cb((void *)11, 4000000000U, (void *)33, (void *)44, (void *)55, (void *)66);
}
int32_t invoke3(int32_t (*cb)(void *, void *, void *)) { return cb((void *)11, (void *)22, (void *)33); }
void invoke4(void (*cb)(void *, void *, void *, void *)) { cb((void *)11, (void *)22, (void *)33, (void *)44); }

int32_t during_call(unsigned char *bytes, int32_t (*cb)(void *, void *, void *)) {
    if (cb((void *)11, (void *)22, (void *)33) != -33) return 98;
    bytes[0] = 231;
    return -41;
}

static int32_t (*saved_callback)(void *, void *, void *);
void register3(int32_t (*cb)(void *, void *, void *)) { saved_callback = cb; }
int32_t fire3(void) { return saved_callback ? invoke3(saved_callback) : 0; }
