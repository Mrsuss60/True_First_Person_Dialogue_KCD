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

    if (!createHook || !destroyHook || !createCave || !destroyCave) {
        logf_("barber unresolved; service exception disabled\n");
        return;
    }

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
          (unsigned long long)createHook,
          (unsigned long long)createCave, (int)usedCreate,
          (unsigned long long)destroyHook,
          (unsigned long long)destroyCave, (int)usedDestroy);
}

void install_commit_hook()
{
    uintptr_t branch = g_addr.selectorCommit;
    uintptr_t cave = g_addr.codeCave;

    if (!branch || !cave || !g_addr.commitTail || !g_addr.noChange) {
        logf_("selector unresolved; hook skipped\n");
        return;
    }

    // Only the opcode is fixed; the displacement was decoded at resolve time.
    if (*(unsigned char *)branch != 0x0F ||
        *(unsigned char *)(branch + 1) != 0x85) {
        logf_("selector branch does not match; hook skipped\n");
        return;
    }

    size_t used = stage_and_commit_cave(cave, 0x88, build_cave, "selector-commit");
    if (!used) return;

    DWORD oldBranch = 0;
    if (!VirtualProtect((void *)branch, 6, PAGE_EXECUTE_READWRITE, &oldBranch)) {
        logf_("selector branch protect failed err=%lu; hook skipped\n", GetLastError());
        return;
    }

    unsigned char patch[6];
    patch[0] = 0xE9;
    *(int32_t *)(patch + 1) = (int32_t)((int64_t)cave - (int64_t)(branch + 5));
    patch[5] = 0x90;
    memcpy((void *)branch, patch, sizeof(patch));

    FlushInstructionCache(GetCurrentProcess(), (void *)branch, sizeof(patch));
    VirtualProtect((void *)branch, 6, oldBranch, &oldBranch);

    InterlockedExchange(&g_hookInstalled, 1);
    logf_("selector commit hook installed branch=0x%llx cave=0x%llx (%d cave bytes)\n",
          (unsigned long long)branch, (unsigned long long)cave, (int)used);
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

    // Selector cave or worker hint must confirm dialogue; the guard re-check
    // below still protects cutscenes and the barber service.
    if (g_guardState != 1 && g_dialogueHint != 1) return false;
    return memory_only_guards_clear();
}

// Called from the RatioStrips setter trampoline. Saves the UI object for
// re-apply; returns the visibility byte to commit.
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

    if (!hook || !cave) {
        logf_("RatioStrips unresolved; skipped\n");
        return;
    }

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

    // Save setter args, call ratio_filter, reproduce the overwritten store,
    // return to the setter body.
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
    logf_("RatioStrips dialogue gate installed hook=0x%llx cave=0x%llx (%d cave bytes)\n",
          (unsigned long long)hook, (unsigned long long)cave, (int)n);
}

void install_fov_tick_hook()
{
    static const unsigned char expected[4] = { 0xF3, 0x0F, 0x10, 0x1D };
    uintptr_t hook = g_addr.fovTickHook;
    uintptr_t cave = g_addr.fovTickCave;

    if (!hook || !cave || !g_addr.fovTickReturn || !g_addr.fovTickTarget) {
        logf_("global-FOV tick unresolved; skipped\n");
        return;
    }

    // Displacement (bytes 4..7) is build-specific; the replay target stays 0x5E6780.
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

    logf_("global cl_fov tick installed hook=0x%llx cave=0x%llx (%d cave bytes)\n",
          (unsigned long long)hook, (unsigned long long)cave, (int)used);
}

void install_blur_guard_patch()
{
    static const unsigned char expected[5] = { 0x74, 0x0A, 0xF3, 0x0F, 0x10 };
    uintptr_t branch = g_addr.dofGate;
    uintptr_t cave = g_addr.blurCave;
    uintptr_t one = g_addr.blurOne;
    uintptr_t dest = g_addr.dofReturn;

    if (!branch || !cave || !one || !dest) {
        logf_("blur guard unresolved; skipped\n");
        return;
    }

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

    // Layout (40 bytes):
    //   mov rax, &g_blurFlag
    //   cmp byte [rax], 0 ; jne zero
    //   test dl, dl       ; je  zero
    //   movss xmm2, [1.0f]; jmp return
    // zero: xorps xmm2, xmm2; jmp return
    unsigned char guardCode[40] = {
        0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,
        0x80, 0x38, 0x00,
        0x75, 0x11,
        0x84, 0xD2,
        0x74, 0x0D,
        0xF3, 0x0F, 0x10, 0x15, 0, 0, 0, 0,
        0xE9, 0, 0, 0, 0,
        0x0F, 0x57, 0xD2,
        0xE9, 0, 0, 0, 0
    };

    uintptr_t flagAddr = (uintptr_t)&g_blurFlag;
    memcpy(guardCode + 2, &flagAddr, sizeof(flagAddr));
    int32_t oneDisp = (int32_t)((int64_t)one - (int64_t)(cave + 27));
    memcpy(guardCode + 23, &oneDisp, 4);
    int32_t jmp1 = (int32_t)((int64_t)dest - (int64_t)(cave + 32));
    memcpy(guardCode + 28, &jmp1, 4);
    int32_t jmp2 = (int32_t)((int64_t)dest - (int64_t)(cave + 40));
    memcpy(guardCode + 36, &jmp2, 4);

    unsigned char patch[5] = { 0xE9, 0, 0, 0, 0 };
    *(int32_t *)(patch + 1) = (int32_t)((int64_t)cave - (int64_t)(branch + 5));

    DWORD oldCave = 0, oldBranch = 0;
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

    logf_("blur strict guard installed branch=0x%llx cave=0x%llx one=0x%llx return=0x%llx\n",
          (unsigned long long)branch, (unsigned long long)cave,
          (unsigned long long)one, (unsigned long long)dest);
}