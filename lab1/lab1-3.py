from pwn import *

conn = remote('ipinfo.io', 80)
request = "GET /ip HTTP/1.1\r\nHost: ipinfo.io\r\nUser-Agent: curl/7.88.1\r\nAccept: */*\r\n\r\n"
conn.send(str.encode(request))
response = conn.recv().decode()
conn.close()
print(f"ip: {response.split()[-1]}")