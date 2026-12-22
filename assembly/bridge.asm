org 100h

jmp start

input_file db '..\request.bin',0
output_file db '..\response.bin',0

buffer db 10 dup(0)
handle dw 0

start:

; Open request.bin
mov ah,3Dh
mov al,00h
lea dx,input_file
int 21h
jc error

mov handle,ax

; Read 10 bytes
mov ah,3Fh
mov bx,handle
mov cx,10
lea dx,buffer
int 21h

; Close input file
mov ah,3Eh
mov bx,handle
int 21h

; Encrypt using XOR 5Ah and ROL 3
mov si,0
mov cx,10

encrypt_loop:

mov al,buffer[si]
xor al,5Ah

rol al,1
rol al,1
rol al,1

mov buffer[si],al

inc si
loop encrypt_loop

; Create response.bin
mov ah,3Ch
mov cx,0
lea dx,output_file
int 21h
jc error

mov handle,ax

; Write encrypted data
mov ah,40h
mov bx,handle
mov cx,10
lea dx,buffer
int 21h

; Close output file
mov ah,3Eh
mov bx,handle
int 21h

; Exit
mov ah,4Ch
mov al,00h
int 21h

error:
mov ah,4Ch
mov al,01h
int 21hs