// An offline compiler fixture. Keep separate byte loads/stores observable.
typedef unsigned char byte;

__declspec(noinline) unsigned transform(volatile byte *dst, unsigned count,
                                       const byte *table, byte mask) {
    unsigned i = 0;
    if (count == 0) return 0;
    do {
        byte item = dst[i];
        dst[i] = table[(item >> 2) & 63] ^ mask;
        ++i;
    } while (i < count);
    return i;
}
