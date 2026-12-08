#include "globals.h"
#include "memory.h"

void emit_barber_gate_bytes(CaveWriter &w, unsigned char active)
{
    w.b(0x50);
    w.mov_rax_imm((uintptr_t)&g_barberActive);
    w.b(0xC6); w.b(0x00); w.b(active);
    w.mov_rax_imm((uintptr_t)&g_guardState);
    w.b(0xC6); w.b(0x00); w.b(0);
    w.mov_rax_imm((uintptr_t)&g_dialogueHint);
    w.b(0xC6); w.b(0x00); w.b(0);
    w.mov_rax_imm((uintptr_t)&g_blurFlag);
    w.b(0xC6); w.b(0x00); w.b(0);
    w.b(0x58);
}

size_t build_barber_create_cave(CaveWriter &w)
{
    const unsigned char prologue[18] = {
        0x48,0x89,0x5C,0x24,0x08,
        0x48,0x89,0x6C,0x24,0x10,
        0x56,0x57,0x41,0x56,
        0x48,0x83,0xEC,0x50
    };
    for (size_t i = 0; i < sizeof(prologue); ++i) w.b(prologue[i]);
    emit_barber_gate_bytes(w, 1);
    w.near_jmp(g_addr.barberCreateReturn);
    return w.off;
}

size_t build_barber_destroy_cave(CaveWriter &w)
{
    const unsigned char prologue[15] = {
        0x48,0x89,0x5C,0x24,0x08,
        0x48,0x89,0x74,0x24,0x10,
        0x57,
        0x48,0x83,0xEC,0x20
    };
    for (size_t i = 0; i < sizeof(prologue); ++i) w.b(prologue[i]);
    emit_barber_gate_bytes(w, 0);
    w.near_jmp(g_addr.barberDestroyReturn);
    return w.off;
}

size_t build_cave(CaveWriter &w)
{
    size_t skipJumps[16];
    int nSkip = 0;

    w.b(0x31); w.b(0xD2);

    w.mov_rax_imm((uintptr_t)&g_barberActive);
    w.b(0x80); w.b(0x38); w.b(0);
    skipJumps[nSkip++] = w.short_jcc(0x75);

    w.b(0x48); w.b(0x8D); w.b(0x87); w.d32(0x330);
    w.b(0x48); w.b(0x39); w.b(0xD8);
    skipJumps[nSkip++] = w.short_jcc(0x75);

    w.b(0x48); w.b(0x8B); w.b(0x48); w.b(0x10);
    w.b(0x48); w.b(0x85); w.b(0xC9);
    skipJumps[nSkip++] = w.short_jcc(0x74);
    w.b(0x80); w.b(0xB9); w.b(0x85); w.b(0); w.b(0); w.b(0); w.b(0);
    skipJumps[nSkip++] = w.short_jcc(0x74);

    w.b(0x80); w.b(0x7F); w.b(0x18); w.b(0);
    skipJumps[nSkip++] = w.short_jcc(0x75);

    w.near_call(g_addr.cutsceneRoot);
    w.b(0x48); w.b(0x85); w.b(0xC0);
    skipJumps[nSkip++] = w.short_jcc(0x74);

    w.b(0x48); w.b(0x8B); w.b(0x48); w.b(0x18);
    w.b(0x48); w.b(0x85); w.b(0xC9);
    skipJumps[nSkip++] = w.short_jcc(0x74);

    w.b(0x80); w.b(0x79); w.b(0x41); w.b(0);
    skipJumps[nSkip++] = w.short_jcc(0x75);

    w.near_call(g_addr.inventoryTest);
    w.b(0x84); w.b(0xC0);
    skipJumps[nSkip++] = w.short_jcc(0x75);

    w.b(0xB2); w.b(0x01);

    w.b(0x48); w.b(0x8D); w.b(0x9F); w.d32(0x1d8);

    size_t skip = w.off;
    for (int i = 0; i < nSkip; ++i) w.rel8(skipJumps[i], skip);

    w.mov_rax_imm((uintptr_t)&g_guardState);
    w.b(0x88); w.b(0x10);

    w.b(0x48); w.b(0x8B); w.b(0x4F); w.b(0x10);
    w.b(0x48); w.b(0x3B); w.b(0xD9);
    w.near_jcc(0x85, g_addr.commitTail);
    w.near_jmp(g_addr.noChange);
    return w.off;
}

size_t build_fov_tick_cave(CaveWriter &w)
{
    w.b(0x50);
    w.b(0x51);
    w.b(0x52);
    w.b(0x41); w.b(0x50);
    w.b(0x41); w.b(0x51);
    w.b(0x41); w.b(0x52);
    w.b(0x41); w.b(0x53);
    w.b(0x48); w.b(0x81); w.b(0xEC); w.d32(0x88);
    for (int i = 0; i < 6; ++i) {
        w.b(0x0F); w.b(0x29);
        w.b((unsigned char)(0x44 + (i << 3))); w.b(0x24);
        w.b((unsigned char)(0x20 + i * 0x10));
    }
    w.mov_rax_imm((uintptr_t)&pov_fov_tick);
    w.b(0xFF); w.b(0xD0);
    for (int i = 0; i < 6; ++i) {
        w.b(0x0F); w.b(0x28);
        w.b((unsigned char)(0x44 + (i << 3))); w.b(0x24);
        w.b((unsigned char)(0x20 + i * 0x10));
    }
    w.b(0x48); w.b(0x81); w.b(0xC4); w.d32(0x88);
    w.b(0x41); w.b(0x5B);
    w.b(0x41); w.b(0x5A);
    w.b(0x41); w.b(0x59);
    w.b(0x41); w.b(0x58);
    w.b(0x5A);
    w.b(0x59);
    w.b(0x58);

    size_t off = w.off;
    w.b(0xF3); w.b(0x0F); w.b(0x10); w.b(0x1D);
    w.d32((uint32_t)((int64_t)(g_addr.fovTickTarget) -
                     (int64_t)(g_addr.fovTickCave + off + 8)));
    w.near_jmp(g_addr.fovTickReturn);
    return w.off;
}