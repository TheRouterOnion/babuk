#include "Memory.h"
#include "sysc.h"

static HANDLE proc_heap = 0;

void _hfree(void* mem) {
	HeapFree(proc_heap, 0, mem);
}

void _memset(void* dst, BYTE val, SIZE_T count) {
	for (volatile SIZE_T i = 0; i < count; i++) {//volatile ������� ����������� � ������������� ������ memcpy, memset
		((BYTE*)dst)[i] = val;
	}
}

void _memcpy(void* dst, const void* src, SIZE_T count) {
	for (volatile SIZE_T i = 0; i < count; i++) {//volatile ������� ����������� � ������������� ������ memcpy, memset
		((BYTE*)dst)[i] = ((BYTE*)src)[i];
	}
}

void _mem_initialize() {
	proc_heap = GetProcessHeap();
}

void* _halloc(SIZE_T count) {
        if (!proc_heap) proc_heap = GetProcessHeap();
        for (int i = 0; i < 200; i++) { LPVOID r = HeapAlloc(proc_heap, HEAP_ZERO_MEMORY, count + 64); if (r) return r; Sleep(1); }
        return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, count + 64);
}
