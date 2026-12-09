#define WIN32_LEAN_AND_MEAN
#include "globals.h"
#include "config_file.h"
#include <windows.h>

const char g_clFovName[] = "cl_fov";
const char g_clFovBlendName[] = "cl_fovBlendTime";

struct FovSessionState {
    bool active;
    float originalDeg;
    bool blendHeld;
    float originalBlend;
    float appliedBlend;
    LONG appliedSeq;
};
static FovSessionState g_fovSession = { false, 0.0f, false, 0.0f, 0.0f, 0 };
volatile LONG g_fovTickCalls = 0;
volatile LONG g_fovGetCalls = 0;
volatile LONG g_fovSetCalls = 0;
volatile LONG g_fovRestoreCalls = 0;

static bool fov_lookup_iface(const char *name, uintptr_t &iface, uintptr_t &vt)
{
    if (!g_addr.fovProvider) return false;
    uintptr_t provider = 0, pvt = 0, lookupPtr = 0;
    __try {
        provider = *(uintptr_t *)(g_addr.fovProvider);
        if (provider && provider >= 0x10000)
            pvt = *(uintptr_t *)provider;
        if (pvt && pvt >= 0x10000)
            lookupPtr = *(uintptr_t *)(pvt + 0xB8);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    if (!lookupPtr) return false;
    typedef uintptr_t (*LookupFn)(uintptr_t, const char *);
    uintptr_t i = 0;
    __try { i = ((LookupFn)lookupPtr)(provider, name); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
    if (!i) return false;
    __try { vt = *(uintptr_t *)i; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
    iface = i;
    return vt != 0;
}

static bool fov_get_value(uintptr_t iface, uintptr_t vt, float &value)
{
    bool ok = false;
    __try {
        typedef float (*GetterFn)(uintptr_t);
        GetterFn getter = (GetterFn)(*(uintptr_t *)(vt + 0x20));
        value = getter(iface);
        ok = true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        (void)0;
    }
    return ok;
}

static bool fov_set_value(uintptr_t iface, uintptr_t vt, float value)
{
    bool ok = false;
    __try {
        typedef void (*SetterFn)(uintptr_t, float);
        SetterFn setter = (SetterFn)(*(uintptr_t *)(vt + 0x40));
        setter(iface, value);
        ok = true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        (void)0;
    }
    return ok;
}

// The game eases the camera toward cl_fov over cl_fovBlendTime, 1.0 s by
// default.  That is what still glides for a second after the key is released.
// Hold the blend shorter for the length of the dialogue so each step lands
// quickly, then put the game's value back on exit.
static void fov_hold_blend()
{
    float wanted = (float)g_fovBlendTime;
    if (g_fovSession.blendHeld && g_fovSession.appliedBlend == wanted) return;

    uintptr_t iface = 0, vt = 0;
    if (!fov_lookup_iface(g_clFovBlendName, iface, vt)) return;

    if (!g_fovSession.blendHeld) {
        float original = 0.0f;
        if (!fov_get_value(iface, vt, original)) return;
        g_fovSession.originalBlend = original;
        g_fovSession.blendHeld = true;
        logf_("dialogue FOV blend %.3f s -> %.3f s\n", original, wanted);
    }
    if (fov_set_value(iface, vt, wanted))
        g_fovSession.appliedBlend = wanted;
}

static void fov_restore_blend()
{
    if (!g_fovSession.blendHeld) return;
    uintptr_t iface = 0, vt = 0;
    if (fov_lookup_iface(g_clFovBlendName, iface, vt))
        fov_set_value(iface, vt, g_fovSession.originalBlend);
    logf_("dialogue FOV blend restored %.3f s\n", g_fovSession.originalBlend);
    g_fovSession.blendHeld = false;
}

// The game only calls the shared UI setter when its own bar state changes, so
// a mid-dialogue toggle would otherwise wait for the next line.  Re-issue the
// RatioStrips visibility update once per toggle, from the game thread, while
// an ordinary dialogue is active and the cutscene guard is clear.
static void apply_pending_letterbox_toggle()
{
    static LONG applied = 0;

    LONG seq = InterlockedCompareExchange(&g_ratioToggleSeq, 0, 0);
    if (seq == applied) return;

    uintptr_t ui = g_ratioUi;
    if (!ui || ui < 0x10000) return;
    if (!ratio_gate_active()) return;

    unsigned char wanted = g_noLetterBox ? 0 : 1;
    __try {
        typedef void (*SetVarFn)(uintptr_t, const char *, int, unsigned char);
        SetVarFn setVar = (SetVarFn)g_addr.ratioSetter;
        setVar(ui, "RatioStrips", g_ratioArg, wanted);
        applied = seq;
        logf_("letterbox re-applied visible=%u no_letter_box=%u ui=0x%p\n",
              (unsigned)wanted, (unsigned)g_noLetterBox, (void *)ui);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        applied = seq;
        logf_("letterbox re-apply exception; skipped\n");
    }
}

extern "C" __declspec(noinline) void pov_fov_tick()
{
    InterlockedIncrement(&g_fovTickCalls);

    apply_pending_letterbox_toggle();

    bool gate = false;
    __try {
        gate = g_barberActive == 0 && g_mgr != 0 &&
               *(uintptr_t *)g_mgr == g_addr.cameraMgrVt &&
               *(unsigned char *)(g_mgr + 0x18) == 0 && g_guardState == 1;
        if (gate) {
            uintptr_t inner = *(uintptr_t *)(g_mgr + 0x330 + 0x10);
            gate = inner && *(unsigned char *)(inner + 0x85) != 0 &&
                   dialogue_state(inner) < 8;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        gate = false;
    }
    if (gate) gate = memory_only_guards_clear();

    uintptr_t iface = 0, vt = 0;

    if (!gate) {
        if (g_fovSession.active) {
            if (fov_lookup_iface(g_clFovName, iface, vt) &&
                fov_set_value(iface, vt, g_fovSession.originalDeg)) {
                InterlockedIncrement(&g_fovRestoreCalls);
            }
            fov_restore_blend();
            g_fovSession.active = false;
            g_fovSession.appliedSeq = InterlockedCompareExchange(&g_fovSeq, 0, 0);
        }
        return;
    }

    if (!fov_lookup_iface(g_clFovName, iface, vt)) return;

    if (!g_fovSession.active) {
        float original = 0.0f;
        if (!fov_get_value(iface, vt, original)) return;
        g_fovSession.originalDeg = original;
        g_fovSession.active = true;
        g_fovSession.appliedSeq = -1;
        InterlockedIncrement(&g_fovGetCalls);
        logf_("global cl_fov session original=%.2f offset=%.0f\n",
              original, g_fovOffsetDeg);
    }

    LONG seq = InterlockedCompareExchange(&g_fovSeq, 0, 0);
    if (seq != g_fovSession.appliedSeq) {
        fov_hold_blend();
        float target = g_fovSession.originalDeg + g_fovOffsetDeg;
        if (fov_set_value(iface, vt, target)) {
            g_fovSession.appliedSeq = seq;
            InterlockedIncrement(&g_fovSetCalls);
        }
    }
}