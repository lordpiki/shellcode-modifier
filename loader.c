// loader.c
// cl loader.c /nologo && loader.exe
#include <windows.h>
#include <stdio.h>

int main(void) {
    // Read shellcode.bin from disk
    FILE *f = fopen("shellcode.bin", "rb");
    if (!f) { puts("open failed"); return 1; }

    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    
    rewind(f);

    // Allocate RWX memory
    unsigned char *buf = VirtualAlloc(NULL, len,
                                      MEM_COMMIT | MEM_RESERVE,
                                      PAGE_EXECUTE_READWRITE);
    if (!buf) { puts("alloc failed"); return 1; }

    fread(buf, 1, len, f);
    fclose(f);

    printf("Shellcode at %p, %ld bytes\n", buf, len);
    printf("Press enter to run...\n");
    getchar();

    // Call it like a function
    ((void(*)())buf)();

    VirtualFree(buf, 0, MEM_RELEASE);
    return 0;
}