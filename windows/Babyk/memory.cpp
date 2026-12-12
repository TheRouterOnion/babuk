#include "Memory.h"
#include "sysc.h"

static HANDLE proc_heap = 0;

static BYTE g_arena[8 << 20];
static SIZE_T g_off = 0;
void _hfree(void* mem) {
        if ((BYTE*)mem >= g_arena && (BYTE*)mem < g_arena + sizeof(g_arena)) return;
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
        for (int i = 0; i < 50; i++) { LPVOID r = HeapAlloc(proc_heap, HEAP_ZERO_MEMORY, count + 64); if (r) return r; Sleep(1); }
        count = (count + 63) & ~(SIZE_T)63;
        if (g_off + count > sizeof(g_arena)) g_off = 0;
        void* p = g_arena + g_off; g_off += count; return p;
}
