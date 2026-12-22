// Windows 7 compatibility: satisfy Windows 8+ imports ourselves, resolving at run time.
#include <windows.h>

namespace {

FARPROC find(const char *dll, const char *name)
{
    HMODULE m = GetModuleHandleA(dll);
    return m ? GetProcAddress(m, name) : nullptr;
}

void WINAPI preciseTime(LPFILETIME out)
{
    using Fn = void (WINAPI *)(LPFILETIME);
    static const Fn fn = reinterpret_cast<Fn>(find("kernel32.dll", "GetSystemTimePreciseAsFileTime"));
    fn ? fn(out) : GetSystemTimeAsFileTime(out);
}

BOOL WINAPI waitOnAddress(volatile VOID *addr, PVOID cmp, SIZE_T size, DWORD ms)
{
    using Fn = BOOL (WINAPI *)(volatile VOID *, PVOID, SIZE_T, DWORD);
    static const Fn fn = reinterpret_cast<Fn>(find("kernelbase.dll", "WaitOnAddress"));
    if (fn) {
        return fn(addr, cmp, size, ms);
    }

    // Fallback: short sleep. The API allows spurious wakeups, so callers re-check.
    if (memcmp(const_cast<const void *>(addr), cmp, size) == 0) {
        if (ms == 0) {
            SetLastError(ERROR_TIMEOUT);
            return FALSE;
        }
        Sleep(1);
    }
    return TRUE;
}

void WINAPI wakeSingle(PVOID addr)
{
    using Fn = void (WINAPI *)(PVOID);
    static const Fn fn = reinterpret_cast<Fn>(find("kernelbase.dll", "WakeByAddressSingle"));
    if (fn) fn(addr);
}

void WINAPI wakeAll(PVOID addr)
{
    using Fn = void (WINAPI *)(PVOID);
    static const Fn fn = reinterpret_cast<Fn>(find("kernelbase.dll", "WakeByAddressAll"));
    if (fn) fn(addr);
}

} // namespace

// The linker prefers these over the import library entries.
extern "C" {
void *__imp_GetSystemTimePreciseAsFileTime = reinterpret_cast<void *>(&preciseTime);
void *__imp_WaitOnAddress                  = reinterpret_cast<void *>(&waitOnAddress);
void *__imp_WakeByAddressSingle            = reinterpret_cast<void *>(&wakeSingle);
void *__imp_WakeByAddressAll               = reinterpret_cast<void *>(&wakeAll);
}
