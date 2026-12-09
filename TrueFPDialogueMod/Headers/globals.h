#pragma once

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stddef.h>

// Per-feature resolution state; installers only run when their group resolved.
struct ResolveStatus {
    bool camera;
    bool guard;
    bool inventory;
    bool selectorSite;
    bool blurSite;
    bool ratioSite;
    bool fovProvider;
    bool fovTickSite;
    bool barberSite;
    bool selector;
    bool blur;
    bool ratio;
    bool fovTick;
    bool barber;
};

struct AddressTable {
    uintptr_t base;
    uintptr_t cameraMgrVt;
    uintptr_t cameraDlgVt;
    uintptr_t cameraFpVt;
    uintptr_t guardGlobal;
    uintptr_t fovProvider;
    uintptr_t cutsceneRoot;
    uintptr_t inventoryTest;
    uintptr_t selectorCommit;
    uintptr_t commitTail;
    uintptr_t noChange;
    uintptr_t codeCave;
    uintptr_t dofGate;
    uintptr_t dofReturn;
    uintptr_t blurCave;
    uintptr_t blurOne;
    uintptr_t ratioSetter;
    uintptr_t ratioReturn;
    uintptr_t ratioCave;
    uintptr_t fovTickHook;
    uintptr_t fovTickReturn;
    uintptr_t fovTickTarget;
    uintptr_t fovTickCave;
    uintptr_t barberCreate;
    uintptr_t barberCreateReturn;
    uintptr_t barberCreateCave;
    uintptr_t barberDestroy;
    uintptr_t barberDestroyReturn;
    uintptr_t barberDestroyCave;
};

extern uintptr_t g_base;
extern AddressTable g_addr;
extern ResolveStatus g_resolve;

extern uintptr_t g_mgr;
extern uintptr_t g_fpVt;
extern unsigned char g_origSelector;
extern bool g_selectorForced;
extern volatile LONG g_selectorLogs;
extern volatile LONG g_hookInstalled;
extern volatile unsigned char g_barberActive;
extern volatile LONG g_barberHooks;
extern volatile unsigned char g_dofSuppressed;
extern volatile LONG g_dofLogs;
extern volatile unsigned char g_guardState;
extern volatile unsigned char g_dialogueHint;
extern volatile unsigned char g_blurFlag;
extern volatile unsigned char g_noLetterBox;
extern volatile LONG g_ratioHits;
extern volatile LONG g_ratioForced;
extern volatile uintptr_t g_ratioUi;
extern volatile int g_ratioArg;
extern volatile unsigned char g_ratioLastVisible;
extern volatile LONG g_ratioToggleSeq;

extern volatile float g_fovOffsetDeg;
extern volatile float g_fovStepDeg;
extern volatile float g_fovBlendTime;
extern volatile LONG g_fovSeq;
extern const float FOV_STEP_DEG_DEFAULT;
extern const float FOV_BLEND_DEFAULT;
extern const float FOV_LIMIT_DEG;

extern volatile LONG g_fovTickCalls;
extern volatile LONG g_fovGetCalls;
extern volatile LONG g_fovSetCalls;
extern volatile LONG g_fovRestoreCalls;

void logf_(const char *fmt, ...);

void resolve_addresses(uintptr_t base);
bool readable(DWORD p);
uintptr_t find_manager(uintptr_t base);
bool memory_only_guards_clear(void);
void log_guard_precheck(void);
unsigned int dialogue_state(uintptr_t inner);

DWORD WINAPI worker(LPVOID);

void install_barber_native_hooks(void);
void install_commit_hook(void);
void install_blur_guard_patch(void);
void install_ratio_guard(void);
void install_fov_tick_hook(void);

bool ratio_gate_active(void);
extern "C" unsigned char ratio_filter(void *ui, const char *name, int arg,
                                      unsigned char visible);

extern "C" __declspec(noinline) void pov_fov_tick(void);
