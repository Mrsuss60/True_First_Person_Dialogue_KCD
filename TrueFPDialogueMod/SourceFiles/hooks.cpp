#define WIN32_LEAN_AND_MEAN
#include "globals.h"
#include "memory.h"
#include <windows.h>
#include <string.h>

void install_barber_native_hooks()
{
    const unsigned char createExpected[18] = {
        0x48,0x89,0x5C,0x24,0x08,
        0x48,0x89,0x6C,0x24,0x10,
        0x56,0x57,0x41,0x56,
        0x48,0x83,0xEC,0x50
    };
    const unsigned char destroyExpected[15] = {
        0x48,0x89,0x5C,0x24,0x08,
        0x48,0x89,0x74,0x24,0x10,
        0x57,
        0x48,0x83,0xEC,0x20
    };

    uintptr_t createHook = g_addr.barberCreate;
    uintptr_t destroyHook = g_addr.barberDestroy;
    uintptr_t createCave = g_addr.barberCreateCave;
    uintptr_t destroyCave = g_addr.barberDestroyCave;

    if (memcmp((void *)createHook, createExpected, sizeof(createExpected)) != 0 ||
        memcmp((void *)destroyHook, destroyExpected, sizeof(destroyExpected)) != 0) {
        logf_("barber native prologue mismatch; service exception disabled\n");
        return;
    }
    for (size_t i = 0; i < 0xA0; ++i) {
        if (*(unsigned char *)(createCave + i) != 0xCC) {
            logf_("barber-create cave not clean at +0x%llx; skipped\n",
                  (unsigned long long)i);
            return;
        }
    }
    for (size_t i = 0; i < 0xA4; ++i) {
        if (*(unsigned char *)(destroyCave + i) != 0xCC) {
            logf_("barber-destroy cave not clean at +0x%llx; skipped\n",
                  (unsigned long long)i);
            return;
        }
    }

    size_t usedCreate = stage_and_commit_cave(createCave, 0xA0,
                                              build_barber_create_cave,
                                              "barber-create");
    size_t usedDestroy = stage_and_commit_cave(destroyCave, 0xA4,
                                               build_barber_destroy_cave,
                                               "barber-destroy");
    if (!usedCreate || !usedDestroy) return;

    DWORD oldCreate = 0, oldDestroy = 0;
    if (!VirtualProtect((void *)createHook, 5, PAGE_EXECUTE_READWRITE, &oldCreate)) {
        logf_("barber-create hook protect failed err=%lu\n", GetLastError());
        return;
    }
    if (!VirtualProtect((void *)destroyHook, 5, PAGE_EXECUTE_READWRITE, &oldDestroy)) {
        VirtualProtect((void *)createHook, 5, oldCreate, &oldCreate);
        logf_("barber-destroy hook protect failed err=%lu\n", GetLastError());
        return;
    }

    unsigned char createPatch[5] = { 0xE9, 0, 0, 0, 0 };
    *(int32_t *)(createPatch + 1) =
        (int32_t)((int64_t)createCave - (int64_t)(createHook + 5));
    unsigned char destroyPatch[5] = { 0xE9, 0, 0, 0, 0 };
    *(int32_t *)(destroyPatch + 1) =
        (int32_t)((int64_t)destroyCave - (int64_t)(destroyHook + 5));

    memcpy((void *)createHook, createPatch, sizeof(createPatch));
    memcpy((void *)destroyHook, destroyPatch, sizeof(destroyPatch));
    FlushInstructionCache(GetCurrentProcess(), (void *)createHook, sizeof(createPatch));
    FlushInstructionCache(GetCurrentProcess(), (void *)destroyHook, sizeof(destroyPatch));
    VirtualProtect((void *)createHook, 5, oldCreate, &oldCreate);
    VirtualProtect((void *)destroyHook, 5, oldDestroy, &oldDestroy);

    logf_("barber native detours installed create=%llx/%llx (%d bytes) "
          "destroy=%llx/%llx (%d bytes)\n",
          (unsigned long long)0x11be584,
          (unsigned long long)0x76960, (int)usedCreate,
          (unsigned long long)0x11bedd4,
          (unsigned long long)0x7945c, (int)usedDestroy);
}

void install_commit_hook()
{
    uintptr_t branch = g_addr.selectorCommit;
    uintptr_t cave = g_addr.codeCave;

    const unsigned char expected[6] = { 0x0F, 0x85, 0xB0, 0xC0, 0x86, 0x00 };
    if (memcmp((void *)branch, expected, sizeof(expected)) != 0) {
        logf_("selector branch does not match; hook skipped\n");
        return;
    }

    DWORD old1, old2;
    if (!VirtualProtect((void *)cave, 0x88, PAGE_EXECUTE_READWRITE, &old1)) {
        logf_("cave protect failed\n");
        return;
    }
    if (!VirtualProtect((void *)branch, 6, PAGE_EXECUTE_READWRITE, &old2)) {
        VirtualProtect((void *)cave, 0x88, old1, &old1);
        return;
    }

    CaveWriter w(cave);
    size_t used = build_cave(w);
    if (used > 0x88) {
        logf_("cave overflow used=%d\n", (int)used);
        VirtualProtect((void *)cave, 0x88, old1, &old1);
        VirtualProtect((void *)branch, 6, old2, &old2);
        return;
    }
    for (size_t i = used; i < 0x88; ++i) w.p[i] = 0xCC;

    unsigned char patch[6];
    patch[0] = 0xE9;
    *(int32_t *)(patch + 1) = (int32_t)((int64_t)cave - (int64_t)(branch + 5));
    patch[5] = 0x90;
    memcpy((void *)branch, patch, sizeof(patch));

    FlushInstructionCache(GetCurrentProcess(), (void *)cave, used);
    FlushInstructionCache(GetCurrentProcess(), (void *)branch, sizeof(patch));
    VirtualProtect((void *)cave, 0x88, old1, &old1);
    VirtualProtect((void *)branch, 6, old2, &old2);

    InterlockedExchange(&g_hookInstalled, 1);
    logf_("selector commit hook installed (%d cave bytes)\n", (int)used);
}

bool ratio_gate_active()
{
    if (!g_mgr) return false;
    __try {
        if (*(uintptr_t *)g_mgr != g_addr.cameraMgrVt) return false;
        if (*(unsigned char *)(g_mgr + 0x18) != 0) return false;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }

    // Either the game-thread selector cave or the worker hint must confirm an
    // ordinary dialogue.  The live guard re-check below still protects
    // authored cutscenes and the barber service.
    if (g_guardState != 1 && g_dialogueHint != 1) return false;
    return memory_only_guards_clear();
}

// Runs on the game thread from the RatioStrips setter trampoline.
// Captures the UI object/argument needed for a live re-apply and returns the
// visibility byte the setter should commit.
extern "C" unsigned char ratio_filter(void *ui, const char *name, int arg,
                                      unsigned char visible)
{
    if (!name) return visible;

    bool match = false;
    __try {
        match = (memcmp(name, "RatioStrips", 12) == 0);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return visible;
    }
    if (!match) return visible;

    g_ratioUi = (uintptr_t)ui;
    g_ratioArg = arg;
    g_ratioLastVisible = visible;
    InterlockedIncrement(&g_ratioHits);

    if (!ratio_gate_active()) return visible;
    if (!g_noLetterBox) return visible;

    InterlockedIncrement(&g_ratioForced);
    return 0;
}

void install_ratio_guard()
{
    const unsigned char expected[5] = { 0x44, 0x88, 0x4C, 0x24, 0x20 };
    uintptr_t hook = g_addr.ratioSetter;
    uintptr_t cave = g_addr.ratioCave;

    if (memcmp((void *)hook, expected, sizeof(expected)) != 0) {
        logf_("RatioStrips setter mismatch; skipped\n");
        return;
    }
    for (size_t i = 0; i < 0xDF; ++i) {
        if (*(unsigned char *)(cave + i) != 0xCC) {
            logf_("RatioStrips cave not empty at +0x%llx; skipped\n",
                  (unsigned long long)i);
            return;
        }
    }

    // Trampoline: preserve the setter arguments, let ratio_filter decide the
    // visibility byte, then reproduce the overwritten instruction and return
    // to the setter body.  Calling C allows the filter to re-read live state
    // and to publish the UI object used for real-time re-apply.
    unsigned char code[0x40];
    size_t n = 0;
    auto b = [&](unsigned char x) { code[n++] = x; };
    auto imm64 = [&](uint64_t v) { memcpy(code + n, &v, 8); n += 8; };

    b(0x51);                                        // push rcx
    b(0x52);                                        // push rdx
    b(0x41); b(0x50);                               // push r8
    b(0x41); b(0x51);                               // push r9
    b(0x48); b(0x83); b(0xEC); b(0x28);             // sub rsp,0x28 (shadow+align)
    b(0x48); b(0xB8); imm64((uint64_t)&ratio_filter); // mov rax,ratio_filter
    b(0xFF); b(0xD0);                               // call rax
    b(0x48); b(0x83); b(0xC4); b(0x28);             // add rsp,0x28
    b(0x41); b(0x88); b(0xC1);                      // mov r9b,al
    b(0x48); b(0x83); b(0xC4); b(0x08);             // add rsp,8 (drop saved r9)
    b(0x41); b(0x58);                               // pop r8
    b(0x5A);                                        // pop rdx
    b(0x59);                                        // pop rcx
    b(0x44); b(0x88); b(0x4C); b(0x24); b(0x20);    // mov [rsp+0x20],r9b

    size_t jmpAt = n;
    b(0xE9);
    int32_t rel = (int32_t)((int64_t)(g_addr.ratioReturn) -
                            (int64_t)(cave + jmpAt + 5));
    memcpy(code + jmpAt + 1, &rel, 4);
    n = jmpAt + 5;

    if (n > 0xDF) {
        logf_("RatioStrips cave overflow %d; skipped\n", (int)n);
        return;
    }

    DWORD oldCave, oldHook;
    if (!VirtualProtect((void *)cave, 0xDF, PAGE_EXECUTE_READWRITE, &oldCave)) {
        logf_("RatioStrips cave protect failed err=%lu\n", GetLastError());
        return;
    }
    memcpy((void *)cave, code, n);
    for (size_t i = n; i < 0xDF; ++i) *(unsigned char *)(cave + i) = 0xCC;
    FlushInstructionCache(GetCurrentProcess(), (void *)cave, n);
    VirtualProtect((void *)cave, 0xDF, oldCave, &oldCave);

    if (!VirtualProtect((void *)hook, 5, PAGE_EXECUTE_READWRITE, &oldHook)) {
        logf_("RatioStrips setter protect failed err=%lu\n", GetLastError());
        return;
    }
    unsigned char patch[5];
    patch[0] = 0xE9;
    int32_t hrel = (int32_t)((int64_t)cave - (int64_t)(hook + 5));
    memcpy(patch + 1, &hrel, 4);
    memcpy((void *)hook, patch, 5);
    FlushInstructionCache(GetCurrentProcess(), (void *)hook, 5);
    VirtualProtect((void *)hook, 5, oldHook, &oldHook);

    g_ratioHits = 0;
    g_ratioForced = 0;
    logf_("RatioStrips dialogue gate installed 55578c->a8021 (%d cave bytes)\n",
          (int)n);
}

void install_fov_tick_hook()
{
    const unsigned char expected[8] = {
        0xF3, 0x0F, 0x10, 0x1D, 0xA1, 0x1E, 0x04, 0x02
    };
    uintptr_t hook = g_addr.fovTickHook;
    uintptr_t cave = g_addr.fovTickCave;

    if (memcmp((void *)hook, expected, sizeof(expected)) != 0) {
        logf_("global-FOV tick hook bytes mismatch; skipped\n");
        return;
    }
    for (size_t i = 0; i < 0xFB; ++i) {
        if (*(unsigned char *)(cave + i) != 0xCC) {
            logf_("global-FOV cave not empty at +0x%llx; skipped\n",
                  (unsigned long long)i);
            return;
        }
    }
    size_t used = stage_and_commit_cave(cave, 0xFB, build_fov_tick_cave,
                                        "global-fov-tick");
    if (!used) return;

    DWORD oldHook;
    if (!VirtualProtect((void *)hook, 5, PAGE_EXECUTE_READWRITE, &oldHook)) {
        logf_("global-FOV tick hook protect failed err=%lu\n", GetLastError());
        return;
    }
    unsigned char patch[5];
    patch[0] = 0xE9;
    *(int32_t *)(patch + 1) =
        (int32_t)((int64_t)cave - (int64_t)(hook + 5));
    memcpy((void *)hook, patch, sizeof(patch));
    FlushInstructionCache(GetCurrentProcess(), (void *)hook, sizeof(patch));
    VirtualProtect((void *)hook, 5, oldHook, &oldHook);

    logf_("global cl_fov tick installed 3e48d7->69605 (%d cave bytes)\n",
          (int)used);
}

void install_blur_guard_patch()
{
    static const unsigned char expected[5] = { 0x74, 0x0A, 0xF3, 0x0F, 0x10 };
    static const unsigned char patch[5]    = { 0xE9, 0x0D, 0x93, 0x0B, 0xFF };
    unsigned char guardCode[40] = {
        0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,
        0x80, 0x38, 0x00,
        0x75, 0x11,
        0x84, 0xD2,
        0x74, 0x0D,
        0xF3, 0x0F, 0x10, 0x15, 0x3D, 0x95, 0x39, 0x02,
        0xE9, 0xDD, 0x6C, 0xF4, 0x00,
        0x0F, 0x57, 0xD2,
        0xE9, 0xD5, 0x6C, 0xF4, 0x00
    };

    uintptr_t branch = g_addr.dofGate;
    uintptr_t cave = g_addr.blurCave;

    if (memcmp((void *)branch, expected, sizeof(expected)) != 0) {
        logf_("blur guard branch mismatch; skipped\n");
        return;
    }
    for (size_t i = 0; i < 0x88; ++i) {
        if (*(unsigned char *)(cave + i) != 0xCC) {
            logf_("blur guard cave not empty at +0x%llx; skipped\n",
                  (unsigned long long)i);
            return;
        }
    }

    uintptr_t flagAddr = (uintptr_t)&g_blurFlag;
    memcpy(guardCode + 2, &flagAddr, sizeof(flagAddr));

    DWORD oldCave, oldBranch;
    if (!VirtualProtect((void *)cave, 0x88, PAGE_EXECUTE_READWRITE, &oldCave)) {
        logf_("blur guard cave protect failed err=%lu\n", GetLastError());
        return;
    }

    memcpy((void *)cave, guardCode, sizeof(guardCode));
    for (size_t i = sizeof(guardCode); i < 0x88; ++i)
        *(unsigned char *)(cave + i) = 0xCC;
    g_blurFlag = 0;
    FlushInstructionCache(GetCurrentProcess(), (void *)cave, sizeof(guardCode));
    VirtualProtect((void *)cave, 0x88, oldCave, &oldCave);

    if (!VirtualProtect((void *)branch, sizeof(patch), PAGE_EXECUTE_READWRITE, &oldBranch)) {
        logf_("blur guard branch protect failed err=%lu\n", GetLastError());
        return;
    }
    memcpy((void *)branch, patch, sizeof(patch));
    FlushInstructionCache(GetCurrentProcess(), (void *)branch, sizeof(patch));
    VirtualProtect((void *)branch, sizeof(patch), oldBranch, &oldBranch);

    logf_("blur strict guard installed fd3f66->8d278 plugin-flag\n");
}