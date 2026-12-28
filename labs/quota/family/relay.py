"""Short-lived UDP relay for two fixed pairs in the isolated DP119 lab."""
import os
import select
import signal
import socket
import sys
from contextlib import ExitStack

ADDRESS='192.0.2.22'
HOME=('192.0.2.21',51821)
PAIRS={41901:('198.51.100.2',51821),41902:('203.0.113.2',51821)}

class Pair:
    def __init__(self,client):
        self.client=client
        self.started=False
        self.sent=[0,0]
        self.blocked=0
        self.refused=0

    def target(self,peer,size,paused):
        # The sender cannot choose a destination or register a new address.
        if not 32<=size<=1500 or peer not in (HOME,self.client) or (peer!=HOME and not self.started):
            self.refused+=1
            return None
        if paused:
            self.blocked+=1
            return None
        self.started=True
        return self.client if peer==HOME else HOME

def serve(control):
    with ExitStack() as stack:
        pairs={}
        for port,client in PAIRS.items():
            sock=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
            sock.bind((ADDRESS,port))
            pairs[sock]=Pair(client)
        paused=False
        control.sendall(b'READY')
        while True:
            ready,_,_=select.select([control,*pairs],[],[],30)
            if not ready:
                raise TimeoutError()
            for sock in ready:
                if sock is control:
                    cmd=control.recv(16)
                    if not cmd or cmd==b'STOP':
                        return
                    if cmd==b'PAUSE' and not paused:
                        paused=True
                    elif cmd==b'RESUME' and paused:
                        paused=False
                    elif cmd!=b'STATS':
                        raise ValueError()
                    stats=[n for pair in pairs.values() for n in (*pair.sent,pair.blocked,pair.refused)]
                    control.sendall(' '.join(map(str,stats)).encode('ascii'))
                    continue
                data,source=sock.recvfrom(1501)
                pair=pairs[sock]
                dest=pair.target(source,len(data),paused)
                if dest is not None:
                    if sock.sendto(data,dest)!=len(data):
                        raise IOError()
                    pair.sent[int(source!=HOME)]+=1

if __name__=='__main__':
    if os.geteuid()!=65534 or os.getegid()!=65534 or os.getgroups():
        sys.exit(1)
    signal.alarm(90)
    with socket.socket(fileno=int(sys.argv[1])) as control:
        serve(control)
