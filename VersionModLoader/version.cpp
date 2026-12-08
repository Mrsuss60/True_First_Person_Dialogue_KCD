#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <string.h>

typedef BOOL   (WINAPI *PFN_GetFileVersionInfoA)(LPCSTR, DWORD, DWORD, LPVOID);
typedef DWORD  (WINAPI *PFN_GetFileVersionInfoSizeA)(LPCSTR, LPDWORD);
typedef BOOL   (WINAPI *PFN_VerQueryValueA)(LPCVOID, LPCSTR, LPVOID *, PUINT);
typedef BOOL   (WINAPI *PFN_GetFileVersionInfoW)(LPCWSTR, DWORD, DWORD, LPVOID);
typedef DWORD  (WINAPI *PFN_GetFileVersionInfoSizeW)(LPCWSTR, LPDWORD);
typedef BOOL   (WINAPI *PFN_VerQueryValueW)(LPCVOID, LPCWSTR, LPVOID *, PUINT);

static HMODULE g_realVersion = NULL;
static HMODULE g_proxy = NULL;

static HMODULE real_version(void)
{
    HMODULE h = (HMODULE)InterlockedCompareExchangePointer((PVOID volatile *)&g_realVersion, NULL, NULL);
    if (!h) {
        char dir[MAX_PATH];
        UINT n = GetSystemDirectoryA(dir, MAX_PATH);
        lstrcatA(dir + n, "\\version.dll");
        h = LoadLibraryA(dir);
        InterlockedCompareExchangePointer((PVOID volatile *)&g_realVersion, h, NULL);
    }
    return h;
}

extern "C" BOOL WINAPI MyGetFileVersionInfoA(LPCSTR f, DWORD h, DWORD len, LPVOID data)
{
    PFN_GetFileVersionInfoA p = (PFN_GetFileVersionInfoA)GetProcAddress(real_version(), "GetFileVersionInfoA");
    return p ? p(f, h, len, data) : FALSE;
}
extern "C" DWORD WINAPI MyGetFileVersionInfoSizeA(LPCSTR f, LPDWORD h)
{
    PFN_GetFileVersionInfoSizeA p = (PFN_GetFileVersionInfoSizeA)GetProcAddress(real_version(), "GetFileVersionInfoSizeA");
    return p ? p(f, h) : 0;
}
extern "C" BOOL WINAPI MyVerQueryValueA(LPCVOID b, LPCSTR s, LPVOID *buf, PUINT len)
{
    PFN_VerQueryValueA p = (PFN_VerQueryValueA)GetProcAddress(real_version(), "VerQueryValueA");
    return p ? p(b, s, buf, len) : FALSE;
}
extern "C" BOOL WINAPI MyGetFileVersionInfoW(LPCWSTR f, DWORD h, DWORD len, LPVOID data)
{
    PFN_GetFileVersionInfoW p = (PFN_GetFileVersionInfoW)GetProcAddress(real_version(), "GetFileVersionInfoW");
    return p ? p(f, h, len, data) : FALSE;
}
extern "C" DWORD WINAPI MyGetFileVersionInfoSizeW(LPCWSTR f, LPDWORD h)
{
    PFN_GetFileVersionInfoSizeW p = (PFN_GetFileVersionInfoSizeW)GetProcAddress(real_version(), "GetFileVersionInfoSizeW");
    return p ? p(f, h) : 0;
}
extern "C" BOOL WINAPI MyVerQueryValueW(LPCVOID b, LPCWSTR s, LPVOID *buf, PUINT len)
{
    PFN_VerQueryValueW p = (PFN_VerQueryValueW)GetProcAddress(real_version(), "VerQueryValueW");
    return p ? p(b, s, buf, len) : FALSE;
}

static DWORD WINAPI load_mods_thread(LPVOID)
{
    Sleep(250);
    char dir[MAX_PATH];
    UINT n = GetModuleFileNameA(g_proxy ? g_proxy : GetModuleHandle(NULL), dir, MAX_PATH);
    if (!n || n >= MAX_PATH) return 0;

    char *slash = strrchr(dir, '\\');
    if (!slash) slash = strrchr(dir, '/');
    if (slash) *(slash + 1) = 0;
    else dir[0] = 0;

    char pattern[MAX_PATH];
    lstrcpynA(pattern, dir, MAX_PATH);
    lstrcatA(pattern, "*.mods");

    WIN32_FIND_DATAA fd;
    HANDLE find = FindFirstFileA(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE) return 0;

    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        char path[MAX_PATH];
        lstrcpynA(path, dir, MAX_PATH);
        lstrcatA(path, fd.cFileName);
        LoadLibraryA(path);
    } while (FindNextFileA(find, &fd));

    FindClose(find);
    return 0;
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_proxy = h;
        DisableThreadLibraryCalls(h);
        CreateThread(NULL, 0, load_mods_thread, NULL, 0, NULL);
    }
    return TRUE;
}
