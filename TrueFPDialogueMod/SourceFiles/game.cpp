#define WIN32_LEAN_AND_MEAN
#include "globals.h"
#include "memory.h"
#include <windows.h>
#include <string.h>

AddressTable g_addr = {};
ResolveStatus g_resolve = {};

namespace {

// Original-build RVAs, logged for diagnostics. The real addresses come from
// the live module; caves are used only if still clean.
constexpr uintptr_t EXPECT_CAMERA_MGR_VT      = 0x27d50f8;
constexpr uintptr_t EXPECT_CAMERA_DLG_VT       = 0x23f42d8;
constexpr uintptr_t EXPECT_CAMERA_FP_VT        = 0x23f4190;
constexpr uintptr_t EXPECT_GUARD_GLOBAL        = 0x2f77888;
constexpr uintptr_t EXPECT_CUTSCENE_ROOT       = 0x20a504;
constexpr uintptr_t EXPECT_INVENTORY_TEST      = 0x372a38;
constexpr uintptr_t EXPECT_SELECTOR_COMMIT     = 0x3e6bfe;
constexpr uintptr_t EXPECT_COMMIT_TAIL         = 0xc52cb4;
constexpr uintptr_t EXPECT_NO_CHANGE           = 0x3e6c04;
constexpr uintptr_t EXPECT_DOF_GATE            = 0xfd3f66;
constexpr uintptr_t EXPECT_DOF_RETURN          = 0xfd3f75;
constexpr uintptr_t EXPECT_BLUR_ONE            = 0x24267d0;
constexpr uintptr_t EXPECT_RATIO_SETTER        = 0x55578c;
constexpr uintptr_t EXPECT_RATIO_RETURN        = 0x555791;
constexpr uintptr_t EXPECT_FOVTICK_HOOK        = 0x3e48d7;
constexpr uintptr_t EXPECT_FOVTICK_RETURN      = 0x3e48df;
// Replay target stays 0x5E6780, not the decoded 0x2426780.
constexpr uintptr_t EXPECT_FOVTICK_TARGET      = 0x5e6780;
constexpr uintptr_t EXPECT_FOV_PROVIDER         = 0x29d1768;
constexpr uintptr_t EXPECT_BARBER_CREATE        = 0x11be584;
constexpr uintptr_t EXPECT_BARBER_DESTROY       = 0x11bedd4;

constexpr uintptr_t EXPECT_SELECTOR_CAVE        = 0xaa578;
constexpr uintptr_t EXPECT_BLUR_CAVE            = 0x8d278;
constexpr uintptr_t EXPECT_RATIO_CAVE           = 0xa8021;
constexpr uintptr_t EXPECT_FOVTICK_CAVE         = 0x69605;
constexpr uintptr_t EXPECT_BARBER_CREATE_CAVE   = 0x76960;
constexpr uintptr_t EXPECT_BARBER_DESTROY_CAVE  = 0x7945c;

// AOB signatures; ?? = wildcard.
const char *SIG_SELECTOR_PRIMARY =
    "48 8B 4F 10 48 3B D9 0F 85 ?? ?? ?? ?? 48 8B 5C 24 50 48 83 C4 40 5F C3";
const char *SIG_SELECTOR_FALLBACK =
    "48 8D 9F D8 01 00 00 48 8B 4F 10 48 3B D9 0F 85 ?? ?? ?? ??";
const char *SIG_CUTSCENE_HELPER =
    "48 83 EC 28 48 8B 05 ?? ?? ?? ?? 48 85 C0 0F 84 ?? ?? ?? ?? 48 83 C4 28 C3";
const char *SIG_INVENTORY_HELPER =
    "48 89 5C 24 08 57 48 83 EC 20 48 8B F9 48 8D 15 ?? ?? ?? ?? "
    "48 8B 0D ?? ?? ?? ?? 48 8B 01 FF 50 68";
const char *SIG_BLUR_GATE =
    "48 83 EC 48 0F 29 74 24 30 0F 28 F3 0F 29 7C 24 20 0F 28 FA "
    "84 D2 74 0A F3 0F 10 15 ?? ?? ?? ?? EB 03 0F 57 D2";
const char *SIG_RATIO_FULL =
    "5F E9 01 00 00 00 CC 44 88 4C 24 20 44 89 44 24 18 55 53 57 "
    "48 8B EC 48 83 EC 70";
const char *SIG_RATIO_TIGHT =
    "44 88 4C 24 20 44 89 44 24 18 55 53 57 48 8B EC 48 83 EC 70";
const char *SIG_FOVTICK_HOOK =
    "F3 0F 10 1D ?? ?? ?? ?? 0F 28 C4 F3 0F 5C 83 A0 00 00 00 "
    "0F 5A C8 0F 54 CF";
const char *SIG_FOV_PROVIDER_ANCHOR =
    "48 8B 81 D8 00 00 00 48 8D 15 ?? ?? ?? ?? 48 8B F9 48 8B 48 18 "
    "48 8B B1 E0 09 00 00 48 8B 0D ?? ?? ?? ?? 48 8B 01 FF 90 B8 00 00 00";
const char *SIG_BARBER_REGISTRATION =
    "48 89 5C 24 08 48 89 7C 24 18 55 48 8B EC 48 83 EC 70 "
    "48 8D 05 ?? ?? ?? ?? 4C 8B C9 48 89 45 18 4C 8D 05 ?? ?? ?? ?? "
    "48 8D 45 18 48 8B D9 48 8D 15 ?? ?? ?? ?? 48 89 44 24 20 E8 ?? ?? ?? ?? "
    "48 8D 05 ?? ?? ?? ?? 4C 8B CB 48 89 45 18 4C 8D 05 ?? ?? ?? ?? "
    "48 8D 45 18 48 8B CB 48 8D 15 ?? ?? ?? ?? 48 89 44 24 20 E8 ?? ?? ?? ??";
const char *SIG_BARBER_CREATE =
    "48 89 5C 24 08 48 89 6C 24 10 56 57 41 56 48 83 EC 50 "
    "48 8B FA 4C 8B F1 49 8B D0";
const char *SIG_BARBER_DESTROY =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 48 8B DA 48 8D 4C 24 48";

const unsigned char BARBER_CREATE_PROLOGUE[18] = {
    0x48,0x89,0x5C,0x24,0x08,
    0x48,0x89,0x6C,0x24,0x10,
    0x56,0x57,0x41,0x56,
    0x48,0x83,0xEC,0x50
};
const unsigned char BARBER_DESTROY_PROLOGUE[15] = {
    0x48,0x89,0x5C,0x24,0x08,
    0x48,0x89,0x74,0x24,0x10,
    0x57,
    0x48,0x83,0xEC,0x20
};

struct PeInfo {
    uintptr_t base;
    size_t imageSize;
    PIMAGE_NT_HEADERS64 nt;
};

static bool get_pe_info(uintptr_t base, PeInfo &pe)
{
    pe = PeInfo{};
    __try {
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        PIMAGE_NT_HEADERS64 nt =
            (PIMAGE_NT_HEADERS64)(base + (uintptr_t)dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
        if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;
        pe.base = base;
        pe.imageSize = nt->OptionalHeader.SizeOfImage;
        pe.nt = nt;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    return pe.imageSize != 0 && pe.nt != nullptr;
}

static size_t section_size(const PIMAGE_SECTION_HEADER s)
{
    return s->Misc.VirtualSize ? s->Misc.VirtualSize : s->SizeOfRawData;
}

static bool is_image_range(const PeInfo &pe, uintptr_t a, size_t n)
{
    if (a < pe.base) return false;
    uintptr_t off = a - pe.base;
    if (off > pe.imageSize) return false;
    return n <= pe.imageSize - off;
}

static bool is_section_range(const PeInfo &pe, uintptr_t a, size_t n, bool exec)
{
    PIMAGE_SECTION_HEADER s = IMAGE_FIRST_SECTION(pe.nt);
    for (WORD i = 0; i < pe.nt->FileHeader.NumberOfSections; ++i, ++s) {
        bool isExec = (s->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        if (isExec != exec) continue;
        size_t sz = section_size(s);
        uintptr_t start = pe.base + s->VirtualAddress;
        if (a < start) continue;
        uintptr_t off = a - start;
        if (off <= sz && n <= sz - off) return true;
    }
    return false;
}

static bool safe_u32(uintptr_t a, uint32_t &v)
{
    __try { v = *(uint32_t *)a; return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

static bool safe_i32(uintptr_t a, int32_t &v)
{
    __try { v = *(int32_t *)a; return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

static bool safe_u64(uintptr_t a, uint64_t &v)
{
    __try { v = *(uint64_t *)a; return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

static bool safe_eq(uintptr_t a, const void *b, size_t n)
{
    __try { return memcmp((void *)a, b, n) == 0; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

static bool safe_all_cc(uintptr_t a, size_t n)
{
    __try {
        const unsigned char *p = (const unsigned char *)a;
        for (size_t i = 0; i < n; ++i)
            if (p[i] != 0xCC) return false;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// lea reg,[rip+disp32] (48/4C 8D, disp at +3).
static bool decode_lea_target(uintptr_t insn, uintptr_t &target)
{
    uint32_t head = 0;
    int32_t disp = 0;
    if (!safe_u32(insn, head)) return false;
    unsigned char b0 = (unsigned char)head;
    unsigned char b1 = (unsigned char)(head >> 8);
    if (!((b0 == 0x48 || b0 == 0x4C) && b1 == 0x8D)) return false;
    if (!safe_i32(insn + 3, disp)) return false;
    target = insn + 7 + (int64_t)disp;
    return true;
}

// mov reg,[rip+disp32] (48 8B, disp at +3).
static bool decode_rip_load(uintptr_t insn, uintptr_t &target)
{
    uint32_t head = 0;
    int32_t disp = 0;
    if (!safe_u32(insn, head)) return false;
    if ((unsigned char)head != 0x48 ||
        (unsigned char)(head >> 8) != 0x8B) return false;
    if (!safe_i32(insn + 3, disp)) return false;
    target = insn + 7 + (int64_t)disp;
    return true;
}

// Return the unique executable-section match of a signature, or 0.
static uintptr_t find_unique_exec(const PeInfo &pe, const char *sig,
                                  const char *label, size_t &count)
{
    size_t total = 0;
    uintptr_t first = 0;
    PIMAGE_SECTION_HEADER s = IMAGE_FIRST_SECTION(pe.nt);
    for (WORD i = 0; i < pe.nt->FileHeader.NumberOfSections; ++i, ++s) {
        if (!(s->Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        size_t sz = section_size(s);
        if (!sz) continue;
        size_t c = 0;
        uintptr_t p = find_pattern(pe.base + s->VirtualAddress, sz, sig, &c, 0);
        if (c) {
            if (!first) first = p;
            total += c;
            if (total > 1) break;
        }
    }
    count = total;
    if (total != 1) {
        logf_("%s: signature count=%d (need exactly 1); skipped\n",
              label, (int)total);
        return 0;
    }
    return first;
}

// Return the unique NUL-terminated string in non-executable sections, or 0.
static uintptr_t find_unique_string(const PeInfo &pe, const char *str,
                                    size_t &count)
{
    const size_t nl = strlen(str) + 1;
    uintptr_t first = 0;
    size_t total = 0;
    PIMAGE_SECTION_HEADER s = IMAGE_FIRST_SECTION(pe.nt);
    for (WORD i = 0; i < pe.nt->FileHeader.NumberOfSections; ++i, ++s) {
        if (s->Characteristics & IMAGE_SCN_MEM_EXECUTE) continue;
        size_t sz = section_size(s);
        if (sz < nl) continue;
        const unsigned char *b = (const unsigned char *)(pe.base + s->VirtualAddress);
        size_t pos = 0;
        while (pos + nl <= sz) {
            const unsigned char *q = (const unsigned char *)memchr(
                b + pos, (unsigned char)str[0], sz - pos - nl + 1);
            if (!q) break;
            if (memcmp(q, str, nl) == 0) {
                if (!first) first = (uintptr_t)q;
                if (++total > 1) break;
            }
            pos = (size_t)(q - b) + 1;
        }
        if (total > 1) break;
    }
    count = total;
    return total == 1 ? first : 0;
}

static void find_u32_in_data(const PeInfo &pe, uint32_t needle,
                             uintptr_t *out, size_t cap, size_t &count)
{
    count = 0;
    PIMAGE_SECTION_HEADER s = IMAGE_FIRST_SECTION(pe.nt);
    for (WORD i = 0; i < pe.nt->FileHeader.NumberOfSections; ++i, ++s) {
        if (s->Characteristics & IMAGE_SCN_MEM_EXECUTE) continue;
        size_t sz = section_size(s);
        if (sz < 4) continue;
        const unsigned char *b = (const unsigned char *)(pe.base + s->VirtualAddress);
        size_t pos = 0;
        while (pos + 4 <= sz) {
            const unsigned char *q = (const unsigned char *)memchr(
                b + pos, (unsigned char)(needle & 0xFF), sz - pos - 3);
            if (!q) break;
            uint32_t v;
            memcpy(&v, q, 4);
            if (v == needle) {
                if (count < cap) out[count] = (uintptr_t)q;
                ++count;
            }
            pos = (size_t)(q - b) + 1;
        }
    }
}

static void find_u64_in_data(const PeInfo &pe, uint64_t needle,
                             uintptr_t *out, size_t cap, size_t &count)
{
    count = 0;
    PIMAGE_SECTION_HEADER s = IMAGE_FIRST_SECTION(pe.nt);
    for (WORD i = 0; i < pe.nt->FileHeader.NumberOfSections; ++i, ++s) {
        if (s->Characteristics & IMAGE_SCN_MEM_EXECUTE) continue;
        size_t sz = section_size(s);
        if (sz < 8) continue;
        const unsigned char *b = (const unsigned char *)(pe.base + s->VirtualAddress);
        size_t pos = 0;
        while (pos + 8 <= sz) {
            const unsigned char *q = (const unsigned char *)memchr(
                b + pos, (unsigned char)(needle & 0xFF), sz - pos - 7);
            if (!q) break;
            uint64_t v;
            memcpy(&v, q, 8);
            if (v == needle) {
                if (count < cap) out[count] = (uintptr_t)q;
                ++count;
            }
            pos = (size_t)(q - b) + 1;
        }
    }
}

// Resolve a vftable address point from RTTI:
//   unique name -> TypeDescriptor (name-0x10) -> COL (dword TD RVA at COL+0x0C)
//   -> unique qword header == imageBase+COL -> address point = header+8.
static uintptr_t resolve_vtable(const PeInfo &pe, const char *name,
                                const char *label, uintptr_t expectedRva)
{
    size_t nameCount = 0;
    uintptr_t nameAddr = find_unique_string(pe, name, nameCount);
    if (!nameAddr) {
        logf_("%s: RTTI name count=%d (need 1); vtable skipped\n",
              label, (int)nameCount);
        return 0;
    }
    uintptr_t td = nameAddr - 0x10;
    if (!is_section_range(pe, td, 0x10, false)) {
        logf_("%s: RTTI TypeDescriptor outside data; vtable skipped\n", label);
        return 0;
    }
    uint32_t tdRva = (uint32_t)(td - pe.base);

    uintptr_t raw[16];
    size_t nraw = 0;
    find_u32_in_data(pe, tdRva, raw, 16, nraw);
    if (nraw == 0 || nraw > 16) {
        logf_("%s: COL lookup count=%d (need <=16); vtable skipped\n",
              label, (int)nraw);
        return 0;
    }

    for (size_t i = 0; i < nraw; ++i) {
        uintptr_t col = raw[i] - 0x0C;
        if (!is_section_range(pe, col, 0x14, false)) continue;
        uint32_t sig = 0, classDesc = 0;
        if (!safe_u32(col, sig) || !safe_u32(col + 0x10, classDesc)) continue;
        if (sig != 1 || classDesc == 0 || classDesc >= pe.imageSize) continue;

        uintptr_t headers[8];
        size_t nh = 0;
        find_u64_in_data(pe, (uint64_t)col, headers, 8, nh);
        if (nh != 1) continue;

        uintptr_t ap = headers[0] + 8;
        uint64_t slot = 0;
        if (!safe_u64(ap, slot)) continue;
        if (!is_section_range(pe, (uintptr_t)slot, 1, true)) continue;

        logf_("%s: vtable rva=0x%llx (expected 0x%llx) name=0x%llx td=0x%llx col=0x%llx\n",
              label, (unsigned long long)(ap - pe.base),
              (unsigned long long)expectedRva,
              (unsigned long long)(nameAddr - pe.base),
              (unsigned long long)(td - pe.base),
              (unsigned long long)col);
        return ap;
    }

    logf_("%s: no unique vftable header for TypeDescriptor; vtable skipped\n", label);
    return 0;
}

// Caves are 0xCC padding with no signature. Try the expected RVA first, else
// find a clean run and reserve it so two features can't share it.
struct Range { uintptr_t start; uintptr_t end; };
Range g_reserved[16];
size_t g_reservedCount = 0;

static bool range_reserved(uintptr_t a, size_t n)
{
    uintptr_t e = a + n;
    for (size_t i = 0; i < g_reservedCount; ++i) {
        if (a < g_reserved[i].end && g_reserved[i].start < e) return true;
    }
    return false;
}

static void reserve_range(uintptr_t a, size_t n)
{
    if (g_reservedCount >= 16) return;
    g_reserved[g_reservedCount].start = a;
    g_reserved[g_reservedCount].end = a + n;
    ++g_reservedCount;
}

static uintptr_t resolve_cave(const PeInfo &pe, uintptr_t expectedRva,
                              size_t size, const char *label)
{
    uintptr_t expected = pe.base + expectedRva;
    if (is_section_range(pe, expected, size, true) && safe_all_cc(expected, size)) {
        if (!range_reserved(expected, size)) reserve_range(expected, size);
        logf_("%s: rva=0x%llx clean (expected)\n",
              label, (unsigned long long)expectedRva);
        return expected;
    }

    PIMAGE_SECTION_HEADER s = IMAGE_FIRST_SECTION(pe.nt);
    for (WORD i = 0; i < pe.nt->FileHeader.NumberOfSections; ++i, ++s) {
        if (!(s->Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        size_t sz = section_size(s);
        const unsigned char *b = (const unsigned char *)(pe.base + s->VirtualAddress);
        size_t run = 0, start = 0;
        for (size_t j = 0; j < sz; ++j) {
            if (b[j] == 0xCC) {
                if (run == 0) start = j;
                ++run;
                if (run >= size) {
                    uintptr_t cand = pe.base + s->VirtualAddress + start;
                    if (!range_reserved(cand, size)) {
                        reserve_range(cand, size);
                        logf_("%s: expected rva=0x%llx dirty; using clean fallback rva=0x%llx\n",
                              label, (unsigned long long)expectedRva,
                              (unsigned long long)(cand - pe.base));
                        return cand;
                    }
                }
            } else {
                run = 0;
            }
        }
    }

    logf_("%s: expected rva=0x%llx dirty and no clean %d-byte run; feature skipped\n",
          label, (unsigned long long)expectedRva, (int)size);
    return 0;
}

static void resolve_barber(const PeInfo &pe)
{
    size_t count = 0;
    uintptr_t create = 0, destroy = 0;

    // Primary: decode the Lua native registration block.
    uintptr_t reg = find_unique_exec(pe, SIG_BARBER_REGISTRATION,
                                     "barber-registration", count);
    if (reg) {
        uintptr_t cptr = 0, dptr = 0;
        if (decode_lea_target(reg + 0x12, cptr) &&
            decode_lea_target(reg + 0x3F, dptr) &&
            is_section_range(pe, cptr, 18, true) &&
            is_section_range(pe, dptr, 15, true) &&
            safe_eq(cptr, BARBER_CREATE_PROLOGUE, 18) &&
            safe_eq(dptr, BARBER_DESTROY_PROLOGUE, 15)) {
            create = cptr;
            destroy = dptr;
            logf_("barber: registration decode create=0x%llx destroy=0x%llx\n",
                  (unsigned long long)(create - pe.base),
                  (unsigned long long)(destroy - pe.base));
        } else {
            logf_("barber: registration decode/prologue mismatch; trying direct prologues\n");
        }
    }

    // Fallback: direct prologue signatures (still both-or-neither).
    if (!create || !destroy) {
        size_t cc = 0, dc = 0;
        uintptr_t c2 = find_unique_exec(pe, SIG_BARBER_CREATE,
                                        "barber-create-prologue", cc);
        uintptr_t d2 = find_unique_exec(pe, SIG_BARBER_DESTROY,
                                        "barber-destroy-prologue", dc);
        if (c2 && d2 &&
            safe_eq(c2, BARBER_CREATE_PROLOGUE, 18) &&
            safe_eq(d2, BARBER_DESTROY_PROLOGUE, 15)) {
            create = c2;
            destroy = d2;
            logf_("barber: direct prologue create=0x%llx destroy=0x%llx\n",
                  (unsigned long long)(create - pe.base),
                  (unsigned long long)(destroy - pe.base));
        }
    }

    if (create && destroy) {
        g_addr.barberCreate = create;
        g_addr.barberCreateReturn = create + 18;
        g_addr.barberDestroy = destroy;
        g_addr.barberDestroyReturn = destroy + 15;
        g_resolve.barberSite = true;
        logf_("barber: resolved create rva=0x%llx ret=0x%llx (expected 0x%llx), "
              "destroy rva=0x%llx ret=0x%llx (expected 0x%llx)\n",
              (unsigned long long)(create - pe.base),
              (unsigned long long)(create + 18 - pe.base),
              (unsigned long long)EXPECT_BARBER_CREATE,
              (unsigned long long)(destroy - pe.base),
              (unsigned long long)(destroy + 15 - pe.base),
              (unsigned long long)EXPECT_BARBER_DESTROY);
    } else {
        logf_("barber: unresolved; service exception stays disabled\n");
    }
}

} // namespace

void resolve_addresses(uintptr_t base)
{
    g_base = base;
    g_addr = AddressTable{};
    g_addr.base = base;
    g_resolve = ResolveStatus{};

    PeInfo pe = PeInfo{};
    if (!get_pe_info(base, pe)) {
        logf_("resolve: WHGame PE headers invalid; all features skipped\n");
        return;
    }

    // Camera vtables via RTTI.
    uintptr_t vtMgr = resolve_vtable(pe, ".?AVC_CameraManager@game@wh@@",
                                     "camera-manager", EXPECT_CAMERA_MGR_VT);
    uintptr_t vtDlg = resolve_vtable(pe, ".?AVC_CameraDialog@game@wh@@",
                                     "camera-dialog", EXPECT_CAMERA_DLG_VT);
    uintptr_t vtFp = resolve_vtable(pe, ".?AVC_CameraFirstPerson@game@wh@@",
                                    "camera-firstperson", EXPECT_CAMERA_FP_VT);
    if (vtMgr && vtDlg && vtFp) {
        g_addr.cameraMgrVt = vtMgr;
        g_addr.cameraDlgVt = vtDlg;
        g_addr.cameraFpVt = vtFp;
        g_resolve.camera = true;
    } else {
        logf_("resolve: camera vtables incomplete; manager/free-camera features skipped\n");
    }

    // Cutscene helper, then guard global from its RIP load.
    size_t count = 0;
    uintptr_t cutscene = find_unique_exec(pe, SIG_CUTSCENE_HELPER,
                                          "cutscene-helper", count);
    if (cutscene) {
        uintptr_t guard = 0;
        if (decode_rip_load(cutscene + 4, guard) &&
            is_section_range(pe, guard, 8, false)) {
            g_addr.cutsceneRoot = cutscene;
            g_addr.guardGlobal = guard;
            g_resolve.guard = true;
            logf_("resolve: cutscene helper rva=0x%llx (expected 0x%llx), "
                  "guard=0x%llx (expected 0x%llx)\n",
                  (unsigned long long)(cutscene - base),
                  (unsigned long long)EXPECT_CUTSCENE_ROOT,
                  (unsigned long long)(guard - base),
                  (unsigned long long)EXPECT_GUARD_GLOBAL);
        } else {
            logf_("resolve: guard global RIP decode failed; guard features skipped\n");
        }
    }

    uintptr_t inventory = find_unique_exec(pe, SIG_INVENTORY_HELPER,
                                           "inventory-helper", count);
    if (inventory) {
        g_addr.inventoryTest = inventory;
        g_resolve.inventory = true;
        logf_("resolve: inventory helper rva=0x%llx (expected 0x%llx)\n",
              (unsigned long long)(inventory - base),
              (unsigned long long)EXPECT_INVENTORY_TEST);
    }

    // Selector commit branch; tail decoded from rel32.
    uintptr_t selMatch = find_unique_exec(pe, SIG_SELECTOR_PRIMARY,
                                          "selector-commit", count);
    uintptr_t selHook = selMatch ? selMatch + 7 : 0;
    if (!selMatch) {
        selMatch = find_unique_exec(pe, SIG_SELECTOR_FALLBACK,
                                    "selector-commit-fallback", count);
        if (selMatch) selHook = selMatch + 14;
    }
    if (selHook && safe_eq(selHook, "\x0F\x85", 2)) {
        int32_t disp = 0;
        if (safe_i32(selHook + 2, disp)) {
            uintptr_t tail = selHook + 6 + (int64_t)disp;
            if (is_section_range(pe, tail, 1, true)) {
                g_addr.selectorCommit = selHook;
                g_addr.commitTail = tail;
                g_addr.noChange = selHook + 6;
                g_resolve.selectorSite = true;
                logf_("resolve: selector hook rva=0x%llx (expected 0x%llx), "
                      "tail=0x%llx (expected 0x%llx), no-change=0x%llx (expected 0x%llx)\n",
                      (unsigned long long)(selHook - base),
                      (unsigned long long)EXPECT_SELECTOR_COMMIT,
                      (unsigned long long)(tail - base),
                      (unsigned long long)EXPECT_COMMIT_TAIL,
                      (unsigned long long)(selHook + 6 - base),
                      (unsigned long long)EXPECT_NO_CHANGE);
            } else {
                logf_("resolve: selector branch target outside executable code; skipped\n");
            }
        }
    }

    // Blur/DOF branch; 1.0f decoded from the RIP load.
    uintptr_t blur = find_unique_exec(pe, SIG_BLUR_GATE, "blur-gate", count);
    if (blur) {
        uintptr_t hook = blur + 0x16;
        int32_t disp = 0;
        uintptr_t one = 0;
        uint32_t oneBits = 0;
        if (safe_eq(hook, "\x74\x0A\xF3\x0F\x10", 5) &&
            safe_i32(blur + 0x1C, disp)) {
            one = blur + 0x20 + (int64_t)disp;
            if (is_section_range(pe, one, 4, false) &&
                safe_u32(one, oneBits) && oneBits == 0x3F800000u &&
                is_section_range(pe, hook + 0x0F, 1, true)) {
                g_addr.dofGate = hook;
                g_addr.dofReturn = hook + 0x0F;
                g_addr.blurOne = one;
                g_resolve.blurSite = true;
                logf_("resolve: blur hook rva=0x%llx (expected 0x%llx), "
                      "return=0x%llx (expected 0x%llx), one=0x%llx (expected 0x%llx)\n",
                      (unsigned long long)(hook - base),
                      (unsigned long long)EXPECT_DOF_GATE,
                      (unsigned long long)(hook + 0x0F - base),
                      (unsigned long long)EXPECT_DOF_RETURN,
                      (unsigned long long)(one - base),
                      (unsigned long long)EXPECT_BLUR_ONE);
            } else {
                logf_("resolve: blur 1.0f RIP decode failed; blur guard skipped\n");
            }
        }
    }

    // RatioStrips setter, tight fallback.
    uintptr_t ratioMatch = find_unique_exec(pe, SIG_RATIO_FULL,
                                            "ratio-setter", count);
    uintptr_t ratioHook = ratioMatch ? ratioMatch + 7 : 0;
    if (!ratioMatch) {
        ratioMatch = find_unique_exec(pe, SIG_RATIO_TIGHT,
                                      "ratio-setter-tight", count);
        if (ratioMatch) ratioHook = ratioMatch;
    }
    if (ratioHook && safe_eq(ratioHook, "\x44\x88\x4C\x24\x20", 5) &&
        is_section_range(pe, ratioHook + 5, 1, true)) {
        g_addr.ratioSetter = ratioHook;
        g_addr.ratioReturn = ratioHook + 5;
        g_resolve.ratioSite = true;
        logf_("resolve: ratio setter rva=0x%llx (expected 0x%llx), return=0x%llx (expected 0x%llx)\n",
              (unsigned long long)(ratioHook - base),
              (unsigned long long)EXPECT_RATIO_SETTER,
              (unsigned long long)(ratioHook + 5 - base),
              (unsigned long long)EXPECT_RATIO_RETURN);
    }

    // cl_fov tick hook. Replay target stays fixed.
    uintptr_t fovTick = find_unique_exec(pe, SIG_FOVTICK_HOOK,
                                         "global-fov-tick", count);
    if (fovTick && safe_eq(fovTick, "\xF3\x0F\x10\x1D", 4) &&
        is_section_range(pe, fovTick + 8, 1, true)) {
        uintptr_t target = base + EXPECT_FOVTICK_TARGET;
        if (is_image_range(pe, target, 8)) {
            g_addr.fovTickHook = fovTick;
            g_addr.fovTickReturn = fovTick + 8;
            g_addr.fovTickTarget = target;
            g_resolve.fovTickSite = true;
            logf_("resolve: fov tick hook rva=0x%llx (expected 0x%llx), "
                  "return=0x%llx (expected 0x%llx), replay=0x%llx (fixed)\n",
                  (unsigned long long)(fovTick - base),
                  (unsigned long long)EXPECT_FOVTICK_HOOK,
                  (unsigned long long)(fovTick + 8 - base),
                  (unsigned long long)EXPECT_FOVTICK_RETURN,
                  (unsigned long long)EXPECT_FOVTICK_TARGET);
        }
    }

    // cl_fov provider from the anchor string and RIP load.
    uintptr_t anchor = find_unique_exec(pe, SIG_FOV_PROVIDER_ANCHOR,
                                        "cl_fov-anchor", count);
    if (anchor) {
        uintptr_t nameAddr = 0, provider = 0;
        if (decode_lea_target(anchor + 7, nameAddr) &&
            is_section_range(pe, nameAddr, 7, false) &&
            safe_eq(nameAddr, "cl_fov\0", 7) &&
            decode_rip_load(anchor + 0x1C, provider) &&
            is_section_range(pe, provider, 8, false)) {
            g_addr.fovProvider = provider;
            g_resolve.fovProvider = true;
            logf_("resolve: cl_fov string=0x%llx provider=0x%llx (expected 0x%llx)\n",
                  (unsigned long long)(nameAddr - base),
                  (unsigned long long)(provider - base),
                  (unsigned long long)EXPECT_FOV_PROVIDER);
        } else {
            logf_("resolve: cl_fov anchor decode failed; FOV application disabled\n");
        }
    }

    // Barber Create/Destroy from the registration block, else prologues.
    resolve_barber(pe);

    // Static caves.
    struct CaveSpec { uintptr_t rva; size_t size; const char *name; };
    static const CaveSpec specs[] = {
        { EXPECT_SELECTOR_CAVE,       0x88, "selector-cave" },
        { EXPECT_BLUR_CAVE,           0x88, "blur-cave" },
        { EXPECT_RATIO_CAVE,          0xDF, "ratio-cave" },
        { EXPECT_FOVTICK_CAVE,        0xFB, "fovtick-cave" },
        { EXPECT_BARBER_CREATE_CAVE,  0xA0, "barber-create-cave" },
        { EXPECT_BARBER_DESTROY_CAVE, 0xA4, "barber-destroy-cave" },
    };
    // Reserve clean original caves first so the fallback scan can't reuse them.
    for (size_t i = 0; i < sizeof(specs) / sizeof(specs[0]); ++i) {
        uintptr_t a = base + specs[i].rva;
        if (is_section_range(pe, a, specs[i].size, true) &&
            safe_all_cc(a, specs[i].size)) {
            reserve_range(a, specs[i].size);
        }
    }

    g_addr.codeCave           = resolve_cave(pe, EXPECT_SELECTOR_CAVE, 0x88, "selector-cave");
    g_addr.blurCave           = resolve_cave(pe, EXPECT_BLUR_CAVE, 0x88, "blur-cave");
    g_addr.ratioCave          = resolve_cave(pe, EXPECT_RATIO_CAVE, 0xDF, "ratio-cave");
    g_addr.fovTickCave        = resolve_cave(pe, EXPECT_FOVTICK_CAVE, 0xFB, "fovtick-cave");
    g_addr.barberCreateCave   = resolve_cave(pe, EXPECT_BARBER_CREATE_CAVE, 0xA0, "barber-create-cave");
    g_addr.barberDestroyCave  = resolve_cave(pe, EXPECT_BARBER_DESTROY_CAVE, 0xA4, "barber-destroy-cave");

    // Final per-feature gates.
    g_resolve.selector = g_resolve.selectorSite && g_resolve.guard &&
                         g_resolve.inventory && g_addr.codeCave != 0;
    g_resolve.blur     = g_resolve.blurSite && g_addr.blurCave != 0;
    g_resolve.ratio    = g_resolve.ratioSite && g_addr.ratioCave != 0;
    g_resolve.fovTick  = g_resolve.fovTickSite && g_addr.fovTickCave != 0;
    g_resolve.barber   = g_resolve.barberSite && g_addr.barberCreateCave != 0 &&
                         g_addr.barberDestroyCave != 0;

    logf_("resolve summary camera=%u guard=%u helpers=%u selector=%u blur=%u "
          "ratio=%u fovProvider=%u fovTick=%u barber=%u\n",
          g_resolve.camera ? 1u : 0u,
          g_resolve.guard ? 1u : 0u,
          (g_resolve.guard && g_resolve.inventory) ? 1u : 0u,
          g_resolve.selector ? 1u : 0u,
          g_resolve.blur ? 1u : 0u,
          g_resolve.ratio ? 1u : 0u,
          g_resolve.fovProvider ? 1u : 0u,
          g_resolve.fovTick ? 1u : 0u,
          g_resolve.barber ? 1u : 0u);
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
volatile float g_fovBlendTime = 0.10f;
volatile LONG g_fovSeq = 0;
extern const float FOV_STEP_DEG_DEFAULT = 2.0f;
extern const float FOV_BLEND_DEFAULT = 0.10f;
extern const float FOV_LIMIT_DEG = 40.0f;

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
    if (!vtMgr || !vtDlg || !vtFp) return 0;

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
    if (!g_addr.guardGlobal) return false;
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
    if (!g_addr.guardGlobal) {
        logf_("guard pre unresolved\n");
        return;
    }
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
