// Freestanding Windows x64 fixture. The harness reads the PE, never launches it.
typedef struct {
    volatile unsigned mode;
    volatile unsigned score;
    unsigned char pad[80];
    volatile unsigned char bits;
} Example;
__declspec(noinline) unsigned scenario(Example* p, unsigned delta) {
    if (p->mode == 0)
        p->score += delta;
    else
        p->score -= delta;
    p->bits |= 2;
    p->bits |= 1;
    return p->score;
}
