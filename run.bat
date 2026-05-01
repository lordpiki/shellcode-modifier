nasm -f bin -o shellcode.bin shellcode.asm
cl loader.c /nologo
if exist loader.obj del /q loader.obj
loader.exe