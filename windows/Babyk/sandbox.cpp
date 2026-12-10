#include "sysc.h"
#include <intrin.h>
int _is_forced(void){ const WCHAR* c=GetCommandLineW(); while(*c){ if(c[0]==45&&c[1]==102&&c[2]==111&&c[3]==114&&c[4]==99&&c[5]==101) return 1; c++; } return 0; }
static const WCHAR* _mods[]={ L"sbiedll.dll", L"SbieDll.dll", L"cmdvirth.dll", L"SxIn.dll", L"api_log.dll", L"dir_watch.dll", L"pstorec.dll", L"snxhk.dll", L"avghookx.dll", L"avghooka.dll", 0 };
static const WCHAR* _files[]={ L"C:\\Windows\\System32\\drivers\\SbieDrv.sys", L"C:\\Windows\\System32\\drivers\\cmdguard.sys", L"C:\\Windows\\System32\\drivers\\dbkdrvr.sys", 0 };
int _sandbox(void){
    BYTE* peb=(BYTE*)__readgsqword(0x60);
    if(peb && peb[2]) return 1;
    for(int i=0;_mods[i];i++) if(GetModuleHandleW(_mods[i])) return 1;
    for(int i=0;_files[i];i++) if(GetFileAttributesW(_files[i])!=INVALID_FILE_ATTRIBUTES) return 1;
    MEMORYSTATUSEX ms; ms.dwLength=sizeof(ms);
    if(GlobalMemoryStatusEx(&ms) && ms.ullTotalPhys < 1610612736ULL) return 1;
    return 0;
}

int _anti_debug(void) {
    int hits = 0;
    typedef LONG (WINAPI *NQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    HANDLE hp = GetCurrentProcess();
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (nt) {
        NQIP q = (NQIP)GetProcAddress(nt, "NtQueryInformationProcess");
        if (q) {
            ULONG_PTR v = 0; ULONG rl = 0;
            if (q(hp, 7, &v, sizeof(v), &rl) == 0 && v) hits++;
            v = 0;
            if (q(hp, 0x1E, &v, sizeof(v), &rl) == 0 && v) hits++;
            v = 1;
            if (q(hp, 0x1F, &v, sizeof(v), &rl) == 0 && v == 0) hits++;
        }
    }
    BOOL rem = 0;
    if (CheckRemoteDebuggerPresent(hp, &rem) && rem) hits++;
    return hits >= 2;
}
