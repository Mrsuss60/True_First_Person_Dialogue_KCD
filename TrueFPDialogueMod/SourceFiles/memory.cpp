#define WIN32_LEAN_AND_MEAN
#include "memory.h"
#include "globals.h"
#include <windows.h>
#include <string.h>
#include <vector>

#define WIN32_LEAN_AND_MEAN
#include "memory.h"
#include <windows.h>
#include <string.h>
#include <vector>

namespace {
std::vector<int> parse_signature(const char *sig)
{
    std::vector<int> out;
    while (*sig) {
        if (*sig == ' ') { ++sig; continue; }
        if (*sig == '?') {
            out.push_back(-1);
            ++sig;
            if (*sig == '?') ++sig;
            continue;
        }
        int hi = -1, lo = -1;
        char c = *sig++;
        if (c >= '0' && c <= '9') hi = c - '0';
        else if (c >= 'a' && c <= 'f') hi = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') hi = c - 'A' + 10;
        else return {};
        c = *sig++;
        if (c >= '0' && c <= '9') lo = c - '0';
        else if (c >= 'a' && c <= 'f') lo = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') lo = c - 'A' + 10;
        else return {};
        out.push_back((hi << 4) | lo);
    }
    return out;
}
}

uintptr_t find_pattern(uintptr_t base, size_t size, const char *sig,
                       size_t *matchCount, size_t maxMatches)
{
    std::vector<int> pat = parse_signature(sig);
    if (matchCount) *matchCount = 0;
    if (pat.empty() || size < pat.size()) return 0;

    const unsigned char *p = (const unsigned char *)base;
    uintptr_t first = 0;
    size_t found = 0;
    for (size_t i = 0; i + pat.size() <= size; ++i) {
        bool ok = true;
        for (size_t j = 0; j < pat.size(); ++j) {
            if (pat[j] >= 0 && p[i + j] != (unsigned char)pat[j]) {
                ok = false;
                break;
            }
        }
        if (!ok) continue;
        if (!first) first = base + i;
        ++found;
        if (maxMatches && found >= maxMatches) break;
    }
    if (matchCount) *matchCount = found;
    return first;
}

uintptr_t find_unique_pattern(uintptr_t base, size_t size, const char *sig,
                              const char *label, size_t matchOffset)
{
    (void)label;
    size_t count = 0;
    uintptr_t p = find_pattern(base, size, sig, &count, 2);
    if (!p || count != 1) return 0;
    return p + matchOffset;
}

bool patch_bytes(uintptr_t address, const void *data, size_t size)
{
    DWORD old = 0;
    if (!VirtualProtect((void *)address, size, PAGE_EXECUTE_READWRITE, &old))
        return false;
    memcpy((void *)address, data, size);
    FlushInstructionCache(GetCurrentProcess(), (void *)address, size);
    DWORD tmp = 0;
    VirtualProtect((void *)address, size, old, &tmp);
    return true;
}

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <vector>

size_t stage_and_commit_cave(uintptr_t cave, size_t caveSize,
                                    size_t (*build)(CaveWriter &),
                                    const char *label)
{
    std::vector<unsigned char> scratch(0x400, 0xCC);
    CaveWriter w(cave, scratch.data(), scratch.size());
    size_t used = build(w);
    if (used > caveSize) {
        logf_("%s cave overflow %d (limit %d); skipped, game bytes untouched\n",
              label, (int)used, (int)caveSize);
        return 0;
    }

    DWORD old;
    if (!VirtualProtect((void *)cave, caveSize, PAGE_EXECUTE_READWRITE, &old)) {
        logf_("%s cave protect failed err=%lu\n", label, GetLastError());
        return 0;
    }
    memcpy((void *)cave, scratch.data(), used);
    for (size_t i = used; i < caveSize; ++i)
        *(unsigned char *)(cave + i) = 0xCC;
    FlushInstructionCache(GetCurrentProcess(), (void *)cave, caveSize);
    VirtualProtect((void *)cave, caveSize, old, &old);
    return used;
}