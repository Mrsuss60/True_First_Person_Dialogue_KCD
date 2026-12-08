#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>

uintptr_t find_pattern(uintptr_t base, size_t size, const char *sig,
                       size_t *matchCount, size_t maxMatches);
uintptr_t find_unique_pattern(uintptr_t base, size_t size, const char *sig,
                              const char *label, size_t matchOffset);
bool patch_bytes(uintptr_t address, const void *data, size_t size);

struct CaveWriter {
    unsigned char *p;
    uintptr_t abs;
    size_t off;
    size_t limit;

    CaveWriter(uintptr_t base)
        : p((unsigned char *)base), abs(base), off(0), limit((size_t)-1) {}

    CaveWriter(uintptr_t absAddr, unsigned char *buf, size_t bufSize)
        : p(buf), abs(absAddr), off(0), limit(bufSize) {}

    void b(unsigned char x) { if (off < limit) p[off++] = x; else ++off; }
    void d32(uint32_t x) { if (off + 4 <= limit) memcpy(p + off, &x, 4); off += 4; }
    void q64(uint64_t x) { if (off + 8 <= limit) memcpy(p + off, &x, 8); off += 8; }
    void mov_rax_imm(uintptr_t x) { b(0x48); b(0xB8); q64((uint64_t)x); }

    void rel8(size_t at, size_t target)
    {
        signed char d = (signed char)((int64_t)target - (int64_t)(at + 2));
        if (at + 2 <= limit) *(signed char *)(p + at + 1) = d;
    }

    void rel32(size_t at, uintptr_t target)
    {
        int32_t d = (int32_t)((int64_t)target - (int64_t)(abs + at + 5));
        if (at + 5 <= limit) memcpy(p + at + 1, &d, 4);
        off = at + 5;
    }

    size_t short_jcc(unsigned char opcode)
    {
        size_t at = off;
        b(opcode);
        b(0);
        return at;
    }

    void near_call(uintptr_t target)
    {
        size_t at = off;
        b(0xE8);
        rel32(at, target);
    }

    void near_jmp(uintptr_t target)
    {
        size_t at = off;
        b(0xE9);
        rel32(at, target);
    }

    void near_jcc(unsigned char second, uintptr_t target)
    {
        size_t at = off;
        b(0x0F);
        b(second);
        d32(0);
        int32_t d = (int32_t)((int64_t)target - (int64_t)(abs + at + 6));
        if (at + 6 <= limit) memcpy(p + at + 2, &d, 4);
        off = at + 6;
    }

    size_t near_jcc_place(unsigned char second)
    {
        size_t at = off;
        b(0x0F);
        b(second);
        d32(0);
        return at;
    }

    void patch_near_jcc(size_t at, size_t targetOff)
    {
        int32_t d = (int32_t)((int64_t)(abs + targetOff) -
                              (int64_t)(abs + at + 6));
        if (at + 6 <= limit) memcpy(p + at + 2, &d, 4);
    }
};

size_t stage_and_commit_cave(uintptr_t cave, size_t caveSize,
                             size_t (*build)(CaveWriter &), const char *label);

size_t build_cave(CaveWriter &w);
size_t build_fov_tick_cave(CaveWriter &w);
void emit_barber_gate_bytes(CaveWriter &w, unsigned char active);
size_t build_barber_create_cave(CaveWriter &w);
size_t build_barber_destroy_cave(CaveWriter &w);
