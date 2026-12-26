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

#ifdef _WIN32
#include <windows.h>
#include <wchar.h>

int32_t wide_many(const wchar_t *first, const wchar_t *second, const wchar_t *third,
                  const wchar_t *fourth, const wchar_t *fifth, const wchar_t *sixth,
                  const wchar_t *seventh, const wchar_t *eighth, const wchar_t *ninth) {
    return first && second && third && fourth && fifth && sixth && seventh && eighth && ninth &&
           wcscmp(first, L"alpha") == 0 && wcscmp(second, L"bravo") == 0 &&
           wcscmp(third, L"6") == 0 && wcscmp(fourth, L"delta") == 0 &&
           wcscmp(fifth, L"\u00e9cho") == 0 && wcscmp(sixth, L"fox") == 0 &&
           wcscmp(seventh, L"golf") == 0 && wcscmp(eighth, L"hotel") == 0 &&
           wcscmp(ninth, L"india") == 0;
}

int32_t wide_callback(const wchar_t *left, int32_t (*callback)(int32_t),
                      const wchar_t *right) {
    if (!left || !right || callback(73) != 73) return 0;
    return wcscmp(left, L"keep-left") == 0 && wcscmp(right, L"keep-right") == 0;
}

int32_t wide_length(const wchar_t *value) {
    SwitchToThread();
    return value ? (int32_t)wcslen(value) : -1;
}
#endif
