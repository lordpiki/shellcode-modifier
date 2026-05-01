; shellcode.asm
; x86-64 Windows shellcode - MessageBoxA via PEB walking
; No hardcoded addresses, fully position-independent
; Assemble with: nasm -f bin -o shellcode.bin shellcode.asm
; Run with the loader below

BITS 64

start:
    ; Save registers we'll clobber
    push rbp
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp, 0x28           ; shadow space + alignment

    ; ---- Find kernel32.dll base via PEB ----
    ; GS:[0x60] = PEB
    ; PEB+0x18  = PEB_LDR_DATA
    ; LDR+0x20  = InMemoryOrderModuleList (Flink)
    ; Walk: [0] = the exe itself, [1] = ntdll, [2] = kernel32

    mov rax, qword [gs:0x60]    ; PEB
    mov rax, [rax + 0x18]       ; PEB->Ldr
    mov rax, [rax + 0x20]       ; Ldr->InMemoryOrderModuleList.Flink (exe)
    mov rax, [rax]              ; -> ntdll entry
    mov rax, [rax]              ; -> kernel32 entry
    mov r12, [rax + 0x20]       ; DllBase of kernel32

    ; ---- Find GetProcAddress via export table ----
    call find_getprocaddress
    mov r13, rax                ; r13 = GetProcAddress

    ; ---- Find LoadLibraryA ----
    lea rdx, [rel str_LoadLibraryA]
    mov rcx, r12
    call r13
    mov rbx, rax                ; rbx = LoadLibraryA

    ; ---- Load user32.dll ----
    lea rcx, [rel str_user32]
    call rbx
    mov rsi, rax                ; rsi = user32.dll base

    ; ---- Find MessageBoxA ----
    lea rdx, [rel str_MessageBoxA]
    mov rcx, rsi
    call r13
    mov rbx, rax                ; rbx = MessageBoxA

    ; ---- Call MessageBoxA(NULL, msg, title, MB_OK) ----
    xor ecx, ecx                ; hWnd = NULL
    lea rdx, [rel str_message]  ; lpText
    lea r8,  [rel str_title]    ; lpCaption
    xor r9d, r9d                ; uType = MB_OK
    call rbx

    ; ---- Done ----
    add rsp, 0x28
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    pop rbp
    ret

; -------------------------------------------------------
; find_getprocaddress
; in:  r12 = kernel32 base
; out: rax = GetProcAddress
; -------------------------------------------------------
find_getprocaddress:
    push rbp
    mov rbp, rsp
    sub rsp, 0x30

    mov rdx, r12
    ; Parse PE export table
    mov eax, dword [rdx + 0x3C]     ; e_lfanew
    mov rsi, rdx
    add rsi, rax                     ; -> PE header
    mov eax, dword [rsi + 0x88]     ; ExportDirectory RVA (optional header + 0x70 + 0x18)
    add rax, rdx                     ; -> ExportDirectory VA

    mov ecx, dword [rax + 0x18]     ; NumberOfNames
    mov r8,  rax

    mov eax, dword [r8 + 0x20]      ; AddressOfNames RVA
    add rax, rdx
    mov rsi, rax                     ; rsi = AddressOfNames

    mov eax, dword [r8 + 0x24]      ; AddressOfNameOrdinals RVA
    add rax, rdx
    mov rdi, rax                     ; rdi = AddressOfNameOrdinals

    mov eax, dword [r8 + 0x1C]      ; AddressOfFunctions RVA
    add rax, rdx
    push rax                         ; [rsp] = AddressOfFunctions

    xor rbx, rbx                    ; loop counter

.name_loop:
    cmp rbx, rcx
    jge .not_found

    mov eax, dword [rsi + rbx*4]    ; name RVA
    add rax, rdx
    ; Compare with "GetProcAddress"
    lea r9, [rel str_GetProcAddress]
    call strcompare
    test rax, rax
    jz .found

    inc rbx
    jmp .name_loop

.found:
    movzx rax, word [rdi + rbx*2]   ; ordinal
    pop r9                           ; AddressOfFunctions
    mov eax, dword [r9 + rax*4]     ; function RVA
    add rax, rdx                     ; final VA
    jmp .done

.not_found:
    pop rax
    xor rax, rax

.done:
    add rsp, 0x30
    pop rbp
    ret

; -------------------------------------------------------
; strcompare: byte-by-byte null-terminated compare
; in:  rax = string A, r9 = string B
; out: rax = 0 if equal, nonzero if not
; clobbers: r10, r11
; -------------------------------------------------------
strcompare:
    push rax
    push r9
.loop:
    mov r10b, byte [rax]
    mov r11b, byte [r9]
    cmp r10b, r11b
    jne .neq
    test r10b, r10b
    jz .eq
    inc rax
    inc r9
    jmp .loop
.eq:
    pop r9
    pop rax
    xor rax, rax
    ret
.neq:
    pop r9
    pop rax
    mov rax, 1
    ret

; -------------------------------------------------------
; Strings (accessed via rel-lea, position independent)
; -------------------------------------------------------
str_GetProcAddress:  db "GetProcAddress", 0
str_LoadLibraryA:    db "LoadLibraryA", 0
str_user32:          db "user32.dll", 0
str_MessageBoxA:     db "MessageBoxA", 0
str_message:         db "Hello from shellcode!", 0
str_title:           db "Shellcode", 0