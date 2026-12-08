#define WIN32_LEAN_AND_MEAN
#include "globals.h"
#include "memory.h"
#include <windows.h>

#define WIN32_LEAN_AND_MEAN
#include "globals.h"
#include "memory.h"
#include <windows.h>

AddressTable g_addr = {};

namespace {
constexpr uintptr_t RVA_CAMERA_MGR_VT       = 0x27d50f8;
constexpr uintptr_t RVA_CAMERA_DLG_VT       = 0x23f42d8;
constexpr uintptr_t RVA_CAMERA_FP_VT        = 0x23f4190;
constexpr uintptr_t RVA_GUARD_GLOBAL        = 0x2f77888;
constexpr uintptr_t RVA_FOV_PROVIDER        = 0x29d1768;
constexpr uintptr_t RVA_CUTSCENE_ROOT       = 0x20a504;
constexpr uintptr_t RVA_INVENTORY_TEST      = 0x372a38;
constexpr uintptr_t RVA_SELECTOR_COMMIT     = 0x3e6bfe;
constexpr uintptr_t RVA_COMMIT_TAIL         = 0xc52cb4;
constexpr uintptr_t RVA_NO_CHANGE           = 0x3e6c04;
constexpr uintptr_t RVA_CODE_CAVE           = 0xaa578;
constexpr uintptr_t RVA_DOF_GATE            = 0xfd3f66;
constexpr uintptr_t RVA_DOF_RETURN          = 0xfd3f75;
constexpr uintptr_t RVA_BLUR_CAVE           = 0x8d278;
constexpr uintptr_t RVA_BLUR_ONE            = 0x24267d0;
constexpr uintptr_t RVA_RATIO_SETTER        = 0x55578c;
constexpr uintptr_t RVA_RATIO_RETURN        = 0x555791;
constexpr uintptr_t RVA_RATIO_CAVE          = 0xa8021;
constexpr uintptr_t RVA_FOVTICK_HOOK        = 0x3e48d7;
constexpr uintptr_t RVA_FOVTICK_RETURN      = 0x3e48df;
constexpr uintptr_t RVA_FOVTICK_TARGET      = 0x5e6780;
constexpr uintptr_t RVA_FOVTICK_CAVE        = 0x69605;
constexpr uintptr_t RVA_BARBER_CREATE       = 0x11be584;
constexpr uintptr_t RVA_BARBER_CREATE_RET   = 0x11be596;
constexpr uintptr_t RVA_BARBER_CREATE_CAVE  = 0x76960;
constexpr uintptr_t RVA_BARBER_DESTROY      = 0x11bedd4;
constexpr uintptr_t RVA_BARBER_DESTROY_RET  = 0x11bede3;
constexpr uintptr_t RVA_BARBER_DESTROY_CAVE = 0x7945c;

uintptr_t resolve_site(uintptr_t base, size_t size, const char *sig,
                       const char *label, size_t matchOffset, uintptr_t fallbackRva)
{
    (void)label;
    uintptr_t p = find_unique_pattern(base, size, sig, label, 0);
    if (!p) return base + fallbackRva;
    return p + matchOffset;
}
}

void resolve_addresses(uintptr_t base)
{
    g_base = base;
    g_addr = AddressTable{};
    g_addr.base = base;
    g_addr.cameraMgrVt = base + RVA_CAMERA_MGR_VT;
    g_addr.cameraDlgVt = base + RVA_CAMERA_DLG_VT;
    g_addr.cameraFpVt = base + RVA_CAMERA_FP_VT;
    g_addr.guardGlobal = base + RVA_GUARD_GLOBAL;
    g_addr.fovProvider = base + RVA_FOV_PROVIDER;
    g_addr.cutsceneRoot = base + RVA_CUTSCENE_ROOT;
    g_addr.inventoryTest = base + RVA_INVENTORY_TEST;
    g_addr.selectorCommit = base + RVA_SELECTOR_COMMIT;
    g_addr.commitTail = base + RVA_COMMIT_TAIL;
    g_addr.noChange = base + RVA_NO_CHANGE;
    g_addr.codeCave = base + RVA_CODE_CAVE;
    g_addr.dofGate = base + RVA_DOF_GATE;
    g_addr.dofReturn = base + RVA_DOF_RETURN;
    g_addr.blurCave = base + RVA_BLUR_CAVE;
    g_addr.blurOne = base + RVA_BLUR_ONE;
    g_addr.ratioSetter = base + RVA_RATIO_SETTER;
    g_addr.ratioReturn = base + RVA_RATIO_RETURN;
    g_addr.ratioCave = base + RVA_RATIO_CAVE;
    g_addr.fovTickHook = base + RVA_FOVTICK_HOOK;
    g_addr.fovTickReturn = base + RVA_FOVTICK_RETURN;
    g_addr.fovTickTarget = base + RVA_FOVTICK_TARGET;
    g_addr.fovTickCave = base + RVA_FOVTICK_CAVE;
    g_addr.barberCreate = base + RVA_BARBER_CREATE;
    g_addr.barberCreateReturn = base + RVA_BARBER_CREATE_RET;
    g_addr.barberCreateCave = base + RVA_BARBER_CREATE_CAVE;
    g_addr.barberDestroy = base + RVA_BARBER_DESTROY;
    g_addr.barberDestroyReturn = base + RVA_BARBER_DESTROY_RET;
    g_addr.barberDestroyCave = base + RVA_BARBER_DESTROY_CAVE;

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)(base + dos->e_lfanew);
    size_t imageSize = nt->OptionalHeader.SizeOfImage;
    auto inside = [base, imageSize](uintptr_t a) {
        return a >= base && a < base + imageSize;
    };

    uintptr_t selector = resolve_site(base, imageSize,
        "48 8D 9F D8 01 00 00 48 8B 4F 10 48 3B D9 0F 85 ?? ?? ?? ?? "
        "48 8B 5C 24 50 48 83 C4 40",
        "selector-commit", 14, RVA_SELECTOR_COMMIT);
    if (selector) {
        int32_t disp = *(int32_t *)(selector + 2);
        uintptr_t tail = selector + 6 + (int64_t)disp;
        if (inside(tail)) {
            g_addr.selectorCommit = selector;
            g_addr.commitTail = tail;
            g_addr.noChange = selector + 6;
        }
    }

    uintptr_t blur = resolve_site(base, imageSize,
        "48 83 EC 48 0F 29 74 24 30 0F 28 F3 0F 29 7C 24 20 0F 28 FA "
        "84 D2 74 0A F3 0F 10 15 ?? ?? ?? ?? EB 03 0F 57 D2",
        "blur-gate", 22, RVA_DOF_GATE);
    if (blur) {
        int32_t disp = *(int32_t *)(blur + 6);
        uintptr_t one = blur + 10 + (int64_t)disp;
        if (inside(one)) g_addr.blurOne = one;
        g_addr.dofGate = blur;
        g_addr.dofReturn = blur + 0x0F;
    }

    uintptr_t ratio = resolve_site(base, imageSize,
        "48 8B 5C 24 30 48 8B 74 24 38 48 83 C4 20 5F E9 01 00 00 00 "
        "CC 44 88 4C 24 20 44 89 44 24 18",
        "ratio-setter", 21, RVA_RATIO_SETTER);
    if (ratio) {
        g_addr.ratioSetter = ratio;
        g_addr.ratioReturn = ratio + 5;
    }

    uintptr_t create = resolve_site(base, imageSize,
        "48 89 5C 24 08 48 89 6C 24 10 56 57 41 56 48 83 EC 50 "
        "48 8B FA 4C 8B F1 49 8B D0 48 8D 4C 24 28",
        "barber-create", 0, RVA_BARBER_CREATE);
    if (create) {
        g_addr.barberCreate = create;
        g_addr.barberCreateReturn = create + 18;
    }

    uintptr_t destroy = resolve_site(base, imageSize,
        "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 "
        "48 8B DA 48 8D 4C 24 48 49 8B D0 49 8B F8",
        "barber-destroy", 0, RVA_BARBER_DESTROY);
    if (destroy) {
        g_addr.barberDestroy = destroy;
        g_addr.barberDestroyReturn = destroy + 15;
    }
}

uintptr_t g_base = 0;
uintptr_t g_mgr = 0;
uintptr_t g_fpVt = 0;
unsigned char g_origSelector = 0xff;
bool g_selectorForced = false;
volatile LONG g_selectorLogs = 0;
volatile LONG g_hookInstalled = 0;
volatile unsigned char g_barberActive = 0;
volatile LONG g_barberHooks = 0;
volatile unsigned char g_dofSuppressed = 0;
volatile LONG g_dofLogs = 0;
volatile unsigned char g_guardState = 0xFF;
volatile unsigned char g_dialogueHint = 0;
volatile unsigned char g_blurFlag = 0;
volatile unsigned char g_noLetterBox = 1;
volatile LONG g_ratioHits = 0;
volatile LONG g_ratioForced = 0;
volatile uintptr_t g_ratioUi = 0;
volatile int g_ratioArg = 0;
volatile unsigned char g_ratioLastVisible = 0;
volatile LONG g_ratioToggleSeq = 0;

volatile float g_fovOffsetDeg = 0.0f;
volatile float g_fovStepDeg = 2.0f;
volatile LONG g_fovSeq = 0;
extern const float FOV_STEP_DEG_DEFAULT = 2.0f;
extern const float FOV_LIMIT_DEG = 40.0f;

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

bool readable(DWORD p)
{
    if (p & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    DWORD b = p & 0xff;
    return b == PAGE_READONLY || b == PAGE_READWRITE ||
           b == PAGE_EXECUTE_READ || b == PAGE_EXECUTE_READWRITE;
}

uintptr_t find_manager(uintptr_t base)
{
    uintptr_t vtMgr = g_addr.cameraMgrVt;
    uintptr_t vtDlg = g_addr.cameraDlgVt;
    uintptr_t vtFp  = g_addr.cameraFpVt;

    SYSTEM_INFO si;
    GetSystemInfo(&si);
    uintptr_t addr = (uintptr_t)si.lpMinimumApplicationAddress;
    uintptr_t max  = (uintptr_t)si.lpMaximumApplicationAddress;

    while (addr < max) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery((void *)addr, &mbi, sizeof(mbi))) break;
        if (mbi.State == MEM_COMMIT && readable(mbi.Protect)) {
            __try {
                uintptr_t *p = (uintptr_t *)mbi.BaseAddress;
                size_t n = mbi.RegionSize / sizeof(uintptr_t);
                for (size_t i = 0; i < n; ++i) {
                    if (p[i] != vtDlg) continue;
                    uintptr_t m = (uintptr_t)&p[i] - 0x330;
                    if (*(uintptr_t *)m == vtMgr && *(uintptr_t *)(m + 0x1d8) == vtFp)
                        return m;
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {}
        }
        addr = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
    }
    return 0;
}

bool memory_only_guards_clear()
{
    __try {
        uintptr_t root = *(uintptr_t *)(g_addr.guardGlobal);
        if (!root || root < 0x10000) return false;
        uintptr_t guard = *(uintptr_t *)(root + 0x18);
        if (!guard || guard < 0x10000) return false;
        if (*(unsigned char *)(guard + 0x41) != 0) return false;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void log_guard_precheck()
{
    __try {
        uintptr_t root = *(uintptr_t *)(g_addr.guardGlobal);
        uintptr_t guard = root ? *(uintptr_t *)(root + 0x18) : 0;
        unsigned cut = guard ? *(unsigned char *)(guard + 0x41) : 0;
        unsigned inv = guard ? *(unsigned char *)(guard + 0x45) : 0;
        logf_("guard pre root=0x%p guard=0x%p cut=%u inv45=%u\n",
              (void *)root, (void *)guard, cut, inv);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        logf_("guard pre exception\n");
    }
}

unsigned int dialogue_state(uintptr_t inner)
{
    return inner ? *(unsigned int *)(inner + 0x10) : 0;
}