#include "args.h"
#include "sysc.h"

bool argz_option(int argc, wchar_t* argv[], const wchar_t* option) {
    for (int i = 1; i < argc; i++) {
        const wchar_t* arg = argv[i];
        if (*arg != L'-') continue;
        while (*arg == L'-') arg++;
        const wchar_t* o = option;
        while (*o && *arg && *o == *arg) { o++; arg++; }
        if (*o == 0 && (*arg == 0 || *arg == L'=')) return true;
    }
    return false;
}

wchar_t* argz_arg(int argc, wchar_t* argv[], int index) {
    int seen = 0;
    for (int i = 1; i < argc; i++) {
        if (argv[i][0] != L'-') {
            if (seen++ == index) return argv[i];
        }
    }
    return 0;
}

wchar_t* argz_value(int argc, wchar_t* argv[], const wchar_t* key) {
    for (int i = 1; i < argc; i++) {
        const wchar_t* arg = argv[i];
        if (*arg != L'-') continue;
        while (*arg == L'-') arg++;
        const wchar_t* k = key;
        while (*k && *arg && *k == *arg) { k++; arg++; }
        if (*k == 0 && *arg == L'=') { wchar_t* v = (wchar_t*)(arg + 1); if (*v == L'"') { v++; wchar_t* e = v; while (*e && *e != L'"') e++; *e = 0; } return v; }
    }
    return 0;
}
