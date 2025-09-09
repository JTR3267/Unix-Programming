#!/usr/bin/env python3
# -*- coding: utf-8 -*-
## Lab sample file for the AUP course by Chun-Ying Huang

import sys
import zlib
from pwn import *
from solpow import solve_pow
from itertools import permutations

class Feedback:
    def __init__(self, guess, feedback):
        self.guess = guess
        self.feedback = feedback

possible_numbers = [''.join(map(str, perm)) for perm in permutations(range(10), 4)]
feedbacks = []

def check_1a2b(guess, target):
    a_count = sum([ 1 if guess[i] == target[i] else 0 for i in range(4) ])
    b_count = sum([ 1 if guess[i] in set(target) else 0 for i in range(4) ]) - a_count
    return a_count, b_count

def solve_1a2b():
    global possible_numbers
    if len(feedbacks) > 0:
        guess_input = feedbacks[-1].guess
        feedback = feedbacks[-1].feedback
        possible_numbers = [
            num for num in possible_numbers if check_1a2b(num, guess_input) == feedback
        ]

def recvmsg(encoded_msg):
    raw_data = base64.b64decode(encoded_msg)
    mlen = int.from_bytes(raw_data[:4], 'big')
    compressed_data = raw_data[4:4+mlen]
    original_msg = zlib.decompress(compressed_data)
    return original_msg

def sendmsg(data):
    data_bytes = data.encode()
    zd = zlib.compress(data_bytes)
    mlen = len(zd)
    length_bytes = mlen.to_bytes(4, 'little')
    message = length_bytes + zd
    encoded_message = base64.b64encode(message).decode()
    return encoded_message.encode()

if len(sys.argv) > 1:
    ## for remote access
    r = remote('up.zoolab.org', 10155)
    solve_pow(r)
else:
    ## for local testing
    r = process('./guess.dist.py', shell=False)

print('*** Implement your solver here ...')

while(True):
    try:
        cur = r.recvline(timeout=0.1)
        try:
            msg = recvmsg(cur)
        except:
            continue
        if msg[4:5] == b'A' and msg[9:10] == b'B':
            print(f"{int.from_bytes(msg[:4], 'big')}A{int.from_bytes(msg[5:9], 'big')}B")
            feedbacks[-1].feedback = (int.from_bytes(msg[:4], 'big'), int.from_bytes(msg[5:9], 'big'))
        else:
            print(msg.decode())
            if "Enter your input" in msg.decode():
                solve_1a2b()
                guess_number = possible_numbers[0]
                print(f"guess_number: {guess_number}")
                r.sendline(sendmsg(guess_number))
                feedbacks.append(Feedback(guess_number, (0, 0)))
                possible_numbers.remove(guess_number)
    except:
        break