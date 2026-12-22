; BookLoop-style request/response 8086 service for Password Vault
; Compile with emu8086 as EXE and save as assembly\VAULTSV.EXE.
; Request: LOGIN|password / ADD|name|password / VIEW / DELETE|index / LOGOUT
; Response is a pipe-delimited transport record; Python only converts it to JSON.
.model small
.stack 100h

MAXE EQU 5
NLEN EQU 10
PLEN EQU 10
REC EQU 20
DBSIZE EQU 101
KEY EQU 5Ah

.data
reqPath db '..\REQUEST.TXT',0
resPath db '..\RESPONSE.TXT',0
dbPath db '..\DATA.DAT',0
secPath db '..\SECURITY.DAT',0
master db 'vault123',0
reqBuf db 255 dup(0)
outBuf db 2048 dup(0)
outLen dw 0
dbBuf db DBSIZE dup(0)
secBuf db 2 dup(0)
field1 db 32 dup(0)
field2 db 32 dup(0)
msgOK db 'OK|',0
msgFAIL db 'FAIL|',0
msgAUTH db 'FAIL|Authentication required.',0
msgFULL db 'FAIL|Vault is full.',0
msgEMPTY db 'FAIL|No accounts saved.',0
msgBAD db 'FAIL|Invalid request.',0
msgDEL db 'OK|Account deleted.',0
msgADD db 'OK|Account saved.',0
msgLOG db 'OK|Logged out.',0
msgLOGIN db 'OK|Authentication successful.',0
msgWRONG db 'FAIL|Wrong master password.',0
pipe db '|',0
crlf db 13,10
.code
main proc
 mov ax,@data
 mov ds,ax
 mov es,ax
 call load_security
 call load_database
 call read_request
 lea si,reqBuf
 call parse_field
 ; field1 now command, SI points after separator or terminator
 ; dispatch using the parsed command
 cmp byte ptr [field1],'L'
 je command_login_or_logout
 cmp byte ptr [field1],'A'
 je command_add
 cmp byte ptr [field1],'V'
 je command_view
 cmp byte ptr [field1],'D'
 je command_delete
 jmp bad_request

command_login_or_logout:
 cmp byte ptr [field1+3],'O'
 jne do_login
 ; LOGOUT
 mov byte ptr [secBuf+1],0
 lea si,msgLOG
 call set_output
 call save_security
 jmp finish
do_login:
 cmp byte ptr [secBuf],0
 je login_locked
 call parse_next
 lea si,field1
 lea di,master
 call strings_equal
 cmp al,1
 je login_good
 cmp byte ptr [secBuf],0
 je login_locked
 dec byte ptr secBuf
 lea si,msgWRONG
 call set_output
 call append_pipe
 mov al,secBuf
 call append_number
 call append_pipe
 mov al,0
 cmp byte ptr [secBuf],0
 jne login_not_locked
 inc al
login_not_locked:
 call append_number
 call save_security
 jmp finish
login_locked:
 lea si,msgWRONG
 call set_output
 call append_pipe
 mov al,0
 call append_number
 call append_pipe
 mov al,1
 call append_number
 jmp finish
login_good:
 mov byte ptr [secBuf],3
 mov byte ptr [secBuf+1],1
 lea si,msgLOGIN
 call set_output
 call save_security
 jmp finish

command_add:
 cmp byte ptr [secBuf+1],1
 jne not_authenticated
 mov al,dbBuf
 cmp al,MAXE
 jae vault_full
 call parse_next
 lea di,field1
 call copy_field_to_temp
 call parse_next
 ; field1 is password; save both in temporary buffers
 lea si,field1
 lea di,field2
 mov cx,11
 xor al,al
 rep stosb
 lea si,field1
 lea di,field2
 mov cx,10
 call copy_z
 ; account name was temporarily stored in outBuf beginning
 mov al,dbBuf
 xor ah,ah
 mov bl,REC
 mul bl
 lea di,dbBuf+1
 add di,ax
 lea si,outBuf
 mov cx,10
 rep movsb
 lea si,field2
 mov cx,10
 call encrypt_field
 lea si,field2
 mov cx,10
 rep movsb
 inc byte ptr dbBuf
 call save_database
 lea si,msgADD
 call set_output
 jmp finish

command_view:
 cmp byte ptr [secBuf+1],1
 jne not_authenticated
 xor bx,bx
 mov bl,dbBuf
 lea si,msgOK
 call set_output
 mov al,bl
 call append_number
 call append_pipe
 xor bx,bx
view_loop:
 mov al,dbBuf
 cmp bl,al
 jae view_done
 ; append name, decrypted password, and encrypted bytes as hex
 mov ax,bx
 mov dl,REC
 mul dl
 lea si,dbBuf+1
 add si,ax
 mov cx,10
 call append_fixed
 call append_pipe
 lea si,dbBuf+1
 add si,ax
 add si,10
 lea di,field2
 mov cx,10
 call decrypt_field
 lea si,field2
 mov cx,10
 call append_fixed
 call append_pipe
 lea si,dbBuf+1
 add si,ax
 add si,10
 mov cx,10
 call append_hex_bytes
 call append_pipe
 inc bl
 jmp view_loop
view_done:
 jmp finish

command_delete:
 cmp byte ptr [secBuf+1],1
 jne not_authenticated
 call parse_next
 mov al,field1
 sub al,'0'
 cmp al,dbBuf
 jae bad_request
 mov bl,al
 mov al,dbBuf
 dec al
 sub al,bl
 xor ah,ah
 mov dl,REC
 mul dl
 mov cx,ax
 xor ax,ax
 mov al,bl
 mov dl,REC
 mul dl
 lea di,dbBuf+1
 add di,ax
 mov si,di
 add si,REC
 rep movsb
 dec byte ptr dbBuf
 call save_database
 lea si,msgDEL
 call set_output
 jmp finish

not_authenticated:
 lea si,msgAUTH
 call set_output
 jmp finish
vault_full:
 lea si,msgFULL
 call set_output
 jmp finish
bad_request:
 lea si,msgBAD
 call set_output
 jmp finish

finish:
 call write_response
 mov ax,4c00h
 int 21h
main endp

read_request proc
 mov dx,offset reqPath
 mov ax,3d00h
 int 21h
 jc rr_done
 mov bx,ax
 push bx
 mov dx,offset reqBuf
 mov cx,254
 mov ah,3fh
 int 21h
 mov bx,ax
 mov byte ptr [reqBuf+bx],0
 pop bx
 mov ah,3eh
 int 21h
rr_done:
 ret
read_request endp

parse_field proc
 ; SI points at next input byte; clear destination then copy field.
 push di
 push cx
 push ax
 lea di,field1
 mov cx,32
 xor al,al
 rep stosb
 pop ax
 pop cx
 lea di,field1
 mov cx,31
pf_loop:
 lodsb
 cmp al,'|'
 je pf_end
 cmp al,0
 je pf_end
 stosb
 loop pf_loop
pf_end:
 mov al,0
 stosb
 pop di
 ret
parse_field endp

parse_next proc
 ; SI already points after the previous delimiter.
 push di
 push cx
 push ax
 lea di,field1
 mov cx,32
 xor al,al
 rep stosb
 pop ax
 pop cx
 lea di,field1
 mov cx,31
pn_loop:
 lodsb
 cmp al,'|'
 je pn_end
 cmp al,0
 je pn_end
 stosb
 loop pn_loop
pn_end:
 xor al,al
 stosb
 pop di
 ret
parse_next endp

strings_equal proc
 push si
 push di
 push cx
 mov cx,32
se_loop:
 mov al,[si]
 cmp al,[di]
 jne se_no
 cmp al,0
 je se_yes
 inc si
 inc di
 loop se_loop
se_no:
 mov al,0
 jmp se_exit
se_yes:
 mov al,1
se_exit:
 pop cx
 pop di
 pop si
 ret
strings_equal endp

copy_z proc
 push ax
cz_loop:
 lodsb
 stosb
 cmp al,0
 je cz_done
 loop cz_loop
cz_done:
 pop ax
 ret
copy_z endp

copy_field_to_temp proc
 ; Store name in output scratch; clear first 10 bytes then copy.
 push si
 push di
 push cx
 lea di,outBuf
 mov cx,10
 mov al,0
 rep stosb
 lea si,field1
 lea di,outBuf
 mov cx,10
 rep movsb
 pop cx
 pop di
 pop si
 ret
copy_field_to_temp endp

encrypt_field proc
 push ax
 push cx
 push si
 push bp
 mov bp,10
ef_loop:
 lodsb
 xor al,KEY
 mov cl,3
 rol al,cl
 mov [si-1],al
 dec bp
 jnz ef_loop
 pop bp
 pop si
 pop cx
 pop ax
 ret
encrypt_field endp

decrypt_field proc
 push ax
 push cx
 push si
 push di
 push bp
 mov bp,10
df_loop:
 lodsb
 mov cl,3
 ror al,cl
 xor al,KEY
 stosb
 dec bp
 jnz df_loop
 pop bp
 pop di
 pop si
 pop cx
 pop ax
 ret
decrypt_field endp

load_database proc
 mov dx,offset dbPath
 mov ax,3d00h
 int 21h
 jc db_empty
 mov bx,ax
 mov dx,offset dbBuf
 mov cx,DBSIZE
 mov ah,3fh
 int 21h
 mov ah,3eh
 int 21h
 ret
db_empty:
 mov byte ptr [dbBuf],0
 ret
load_database endp

save_database proc
 mov dx,offset dbPath
 mov ah,3ch
 xor cx,cx
 int 21h
 jc sd_done
 mov bx,ax
 mov dx,offset dbBuf
 mov cx,DBSIZE
 mov ah,40h
 int 21h
 mov ah,3eh
 int 21h
sd_done:
 ret
save_database endp

load_security proc
 mov byte ptr [secBuf],3
 mov byte ptr [secBuf+1],0
 mov dx,offset secPath
 mov ax,3d00h
 int 21h
 jc ls_done
 mov bx,ax
 mov dx,offset secBuf
 mov cx,2
 mov ah,3fh
 int 21h
 mov ah,3eh
 int 21h
ls_done:
 ret
load_security endp

save_security proc
 mov dx,offset secPath
 mov ah,3ch
 xor cx,cx
 int 21h
 jc ss_done
 mov bx,ax
 mov dx,offset secBuf
 mov cx,2
 mov ah,40h
 int 21h
 mov ah,3eh
 int 21h
ss_done:
 ret
save_security endp

set_output proc
 mov outLen,0
 call append_string
 ret
set_output endp

append_string proc
 push ax
 push di
 lea di,outBuf
 add di,outLen
as_loop:
 lodsb
 cmp al,0
 je as_done
 stosb
 inc outLen
 jmp as_loop
as_done:
 pop di
 pop ax
 ret
append_string endp

append_pipe proc
 mov al,'|'
 call append_char
 ret
append_pipe endp

append_char proc
 push di
 lea di,outBuf
 add di,outLen
 stosb
 inc outLen
 pop di
 ret
append_char endp

append_number proc
 add al,'0'
 call append_char
 ret
append_number endp

append_fixed proc
 push ax
 push cx
af_loop:
 lodsb
 cmp al,0
 je af_pad
 call append_char
 loop af_loop
 jmp af_done
af_pad:
 mov al,' '
 call append_char
 loop af_pad
af_done:
 pop cx
 pop ax
 ret
append_fixed endp

append_hex_bytes proc
 push ax
 push bx
 push cx
ah_loop:
 lodsb
 mov bl,al
 shr al,1
 shr al,1
 shr al,1
 shr al,1
 and al,0fh
 call hex_char
 mov al,bl
 and al,0fh
 call hex_char
 mov al,' '
 call append_char
 loop ah_loop
 pop cx
 pop bx
 pop ax
 ret
append_hex_bytes endp

hex_char proc
 cmp al,9
 jbe hc_digit
 add al,7
hc_digit:
 add al,'0'
 call append_char
 ret
hex_char endp

write_response proc
 mov dx,offset resPath
 mov ah,3ch
 xor cx,cx
 int 21h
 jc wr_done
 mov bx,ax
 mov dx,offset outBuf
 mov cx,outLen
 mov ah,40h
 int 21h
 mov ah,3eh
 int 21h
wr_done:
 ret
write_response endp

end main
