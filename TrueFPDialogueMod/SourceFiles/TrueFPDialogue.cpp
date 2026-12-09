#define WIN32_LEAN_AND_MEAN
#include "globals.h"
#include "config_file.h"
#include "logger.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <iostream>

void logf_(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf_s(buf, sizeof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    if (n > 0) {
        std::cout << buf;
        std::cout.flush();
    }
}

static bool key_down(int vk)
{
    return vk > 0 && vk < 256 && (GetAsyncKeyState(vk) & 0x8000) != 0;
}

// Same hold behavior as the original freelook build: one step on the key edge,
// then repeat after 120 ms and every 25 ms while held.
static const DWORD FOV_REPEAT_DELAY_MS = 120;
static const DWORD FOV_REPEAT_RATE_MS = 25;

DWORD WINAPI worker(LPVOID)
{
    uintptr_t base = 0;
    for (int i = 0; i < 600 && !base; ++i) {
        base = (uintptr_t)GetModuleHandleW(L"WHGame.dll");
        if (!base) Sleep(100);
    }
    if (!base) { logf_("WHGame.dll never appeared\n"); return 0; }

    g_base = base;
    resolve_addresses(base);
    g_fpVt = g_addr.cameraFpVt;

    if (g_resolve.barber)   install_barber_native_hooks();
    if (g_resolve.selector) install_commit_hook();
    if (g_resolve.blur)     install_blur_guard_patch();
    if (g_resolve.ratio)    install_ratio_guard();
    if (g_resolve.fovTick)  install_fov_tick_hook();

    LoadConfig();
    logf_("dialogue FOV offset loaded %.0f deg\n", (float)g_fovOffsetDeg);

    uintptr_t lastInner = 0;
    unsigned int lastState = 0;
    unsigned char lastFlag = 0, lastPub = 0xFE, lastBarber = 0;
    unsigned long lastHits = 0, lastForced = 0;
    bool lastFovActive = false;
    bool wasDlgActive = false;
    bool keyLast[256] = {};
    int prevFovDir = 0;
    DWORD fovRepeatAt = 0;
    bool fovStepChanged = false;
    ULONGLONG lastToggleMs = 0;
    int configCheckCounter = 0;

    for (;;) {
        if (++configCheckCounter >= 100) {
            configCheckCounter = 0;
            if (HasConfigChanged()) LoadConfig();
        }

        if (!g_mgr || *(uintptr_t *)g_mgr != g_addr.cameraMgrVt) {
            uintptr_t m = find_manager(base);
            if (m) { g_mgr = m; logf_("manager=0x%p\n", (void *)m); }
        }

        if (g_mgr) {
            if (g_origSelector == 0xff)
                g_origSelector = *(unsigned char *)(g_mgr + 0x18);

            uintptr_t inner = 0;
            __try { inner = *(uintptr_t *)(g_mgr + 0x330 + 0x10); }
            __except (EXCEPTION_EXECUTE_HANDLER) { inner = 0; }

            unsigned int state = 0;
            unsigned char flag85 = 0;
            __try {
                state = dialogue_state(inner);
                flag85 = inner ? *(unsigned char *)(inner + 0x85) : 0;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                state = 0;
                flag85 = 0;
            }

            unsigned char pub = g_guardState;
            unsigned char barber = g_barberActive;
            bool precheck = memory_only_guards_clear();

            if (inner != lastInner || state != lastState || flag85 != lastFlag ||
                pub != lastPub || barber != lastBarber) {
                uintptr_t vt = inner ? *(uintptr_t *)inner : 0;
                logf_("state inner=0x%p vt=+0x%llx state=%u flag=%u active=%u pre=%u barber=%u\n",
                      (void *)inner,
                      inner ? (unsigned long long)(vt - base) : 0ULL,
                      state, (unsigned)flag85, (unsigned)pub,
                      precheck ? 1U : 0U, (unsigned)barber);
                if (barber != lastBarber && InterlockedIncrement(&g_barberHooks) <= 40)
                    logf_("barber service %s (native detour)\n",
                          barber ? "CREATE" : "DESTROY");
                log_guard_precheck();
                lastInner = inner;
                lastState = state;
                lastFlag = flag85;
                lastPub = pub;
                lastBarber = barber;
            }

            unsigned long hits = (unsigned long)g_ratioHits;
            unsigned long forced = (unsigned long)g_ratioForced;
            if (hits != lastHits || forced != lastForced) {
                logf_("RatioStrips setter hits=%lu forced=%lu visible=%u no_letter_box=%u ui=0x%p arg=0x%X\n",
                      hits, forced, (unsigned)g_ratioLastVisible,
                      (unsigned)g_noLetterBox, (void *)g_ratioUi,
                      (unsigned)g_ratioArg);
                lastHits = hits;
                lastForced = forced;
            }

            bool rawDlg = inner && flag85 && state < 8;
            // Barber haircut/shave service is the only targeted exception.
            // It disables the plugin camera override, FOV control, and blur
            // suppression for the whole service lifetime, then lets the
            // ordinary dialogue gate resume unchanged on Cleanup().
            bool dlgActive = rawDlg && g_barberActive == 0;

            // The captured UI object belongs to the current dialogue only.
            // Forget it on exit so a later toggle cannot touch a stale object.
            if (wasDlgActive && !dlgActive) g_ratioUi = 0;
            wasDlgActive = dlgActive;

            unsigned char cur = 0;
            __try { cur = *(unsigned char *)(g_mgr + 0x18); }
            __except (EXCEPTION_EXECUTE_HANDLER) { cur = 0xFF; }
            bool fovActive = dlgActive && precheck && pub == 1 && cur == 0;

            if (dlgActive && cur != 0) {
                *(unsigned char *)(g_mgr + 0x18) = 0;
                if (!g_selectorForced) {
                    if (InterlockedIncrement(&g_selectorLogs) <= 20)
                        logf_("selector forced 1->0 inner=0x%p flag=%u state=%u hook=%ld\n",
                              (void *)inner,
                              (unsigned)flag85,
                              state,
                              InterlockedCompareExchange(&g_hookInstalled, 0, 0));
                }
                g_selectorForced = true;
            } else if (!dlgActive && g_selectorForced) {
                *(unsigned char *)(g_mgr + 0x18) = g_origSelector;
                g_selectorForced = false;
                g_guardState = 0;
                if (InterlockedIncrement(&g_selectorLogs) <= 20)
                    logf_("selector restored to %u\n", (unsigned)g_origSelector);
            }

            g_dialogueHint = (dlgActive && precheck) ? 1 : 0;

            bool blurActive = dlgActive && precheck;

            unsigned char suppress = blurActive ? 1 : 0;
            if (g_dofSuppressed != suppress) {
                g_dofSuppressed = suppress;
                if (InterlockedIncrement(&g_dofLogs) <= 40)
                    logf_("dialogue DoF suppress=%u inner=0x%p flag=%u state=%u active=%u\n",
                          (unsigned)suppress, (void *)inner,
                          (unsigned)flag85, state, (unsigned)pub);
            }
            g_blurFlag = suppress;

            bool incDown = key_down(Config::IncreaseFovKey);
            bool decDown = key_down(Config::DecreaseFovKey);
            bool resetDown = key_down(Config::ResetFovKey);
            bool toggleDown = key_down(Config::ToggleLetterBoxKey);

            int fovDir = 0;
            if (fovActive) {
                fovDir = incDown ? 1 : (decDown ? -1 : 0);
                bool fovReleased = (fovDir == 0 && prevFovDir != 0);
                DWORD nowKey = GetTickCount();
                float nextValue = (float)g_fovOffsetDeg;
                if (fovDir != prevFovDir) {
                    nextValue += (float)fovDir * (float)g_fovStepDeg;
                    fovRepeatAt = nowKey + FOV_REPEAT_DELAY_MS;
                    prevFovDir = fovDir;
                } else if (fovDir && nowKey >= fovRepeatAt) {
                    nextValue += (float)fovDir * (float)g_fovStepDeg;
                    fovRepeatAt = nowKey + FOV_REPEAT_RATE_MS;
                }
                if (nextValue > FOV_LIMIT_DEG) nextValue = FOV_LIMIT_DEG;
                if (nextValue < -FOV_LIMIT_DEG) nextValue = -FOV_LIMIT_DEG;
                if (nextValue != (float)g_fovOffsetDeg) {
                    g_fovOffsetDeg = nextValue;
                    InterlockedIncrement(&g_fovSeq);
                    SaveConfig();
                    fovStepChanged = true;
                }

                if (fovReleased && fovStepChanged) {
                    logf_("dialogue FOV offset saved %.0f deg (step %.0f)\n",
                          (float)g_fovOffsetDeg, (float)g_fovStepDeg);
                    fovStepChanged = false;
                }

                if (resetDown && !keyLast[Config::ResetFovKey]) {
                    g_fovOffsetDeg = 0.0f;
                    InterlockedIncrement(&g_fovSeq);
                    SaveConfig();
                    fovStepChanged = false;
                    logf_("dialogue FOV reset to 0 deg\n");
                }
            } else {
                if (prevFovDir != 0 && fovStepChanged) {
                    logf_("dialogue FOV offset saved %.0f deg (step %.0f)\n",
                          (float)g_fovOffsetDeg, (float)g_fovStepDeg);
                    fovStepChanged = false;
                }
                prevFovDir = 0;
                fovRepeatAt = 0;
            }

            keyLast[Config::IncreaseFovKey] = incDown;
            keyLast[Config::DecreaseFovKey] = decDown;
            keyLast[Config::ResetFovKey] = resetDown;

            if (toggleDown && !keyLast[Config::ToggleLetterBoxKey]) {
                ULONGLONG nowMs = GetTickCount64();
                if (nowMs - lastToggleMs >= 120) {
                    lastToggleMs = nowMs;
                    g_noLetterBox = g_noLetterBox ? 0 : 1;
                    InterlockedIncrement(&g_ratioToggleSeq);
                    SaveConfig();
                    logf_("no_letter_box toggled to %u\n", (unsigned)g_noLetterBox);
                }
            }
            keyLast[Config::ToggleLetterBoxKey] = toggleDown;

            if (fovActive != lastFovActive) {
                lastFovActive = fovActive;
                InterlockedIncrement(&g_fovSeq);
            }
        }
        Sleep(10);
    }
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        Logger::Initialize();
        logf_("TrueFP_Dialogue proxy loaded\n");
        CreateThread(NULL, 0, worker, NULL, 0, NULL);
    }
    else if (reason == DLL_PROCESS_DETACH) {
        Logger::Shutdown();
    }
    return TRUE;
}
