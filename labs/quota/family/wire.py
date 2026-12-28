"""Two temporary WireGuard clients and one isolated lab gateway."""
import select
import os, sys, json, shutil, subprocess as sp, socket, signal, time, resource

ENV = {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL':'C', 'HOME':'/'}
STAGE = 'PREPARATION'
def phase(s):
    global STAGE
    STAGE = s


def need(ok):
    if not ok:
        raise RuntimeError(STAGE)

def run(*args, data=None, keep=()):
    r=sp.run(args, input=data if data is not None else b'', stdout=sp.PIPE, stderr=sp.PIPE,
             env=ENV, timeout=5, check=True, pass_fds=keep)
    return r.stdout.decode('ascii').strip()

def ip(*args):
    return run('ip',*args)

def wg(*args):
    return run('wg',*args)

class Networks:
    def __init__(self):
        self.original=os.stat('/proc/self/ns/net').st_ino
        self.fds={}
        self.sockets=[]
        self.keys={}
    def allocate(self, name):
        os.unshare(os.CLONE_NEWNET)
        fd=os.open('/proc/self/ns/net',os.O_RDONLY|os.O_CLOEXEC)
        need(os.fstat(fd).st_ino!=self.original)
        self.fds[name]=fd
        need(len({os.fstat(f).st_ino for f in self.fds.values()})==len(self.fds))
        need([i['ifname'] for i in json.loads(ip('-j','link','show'))]==['lo'])
        ip('link','set','lo','up')
    def select(self,name):
        os.setns(self.fds[name],os.CLONE_NEWNET)
        need(os.stat('/proc/self/ns/net').st_ino==os.fstat(self.fds[name]).st_ino)
    def wireguard(self,name,address):
        ip('link','add','wgdp115','type','wireguard')
        secret=run('wg','genkey').encode('ascii')+b'\n'
        run('wg','set','wgdp115','private-key','/dev/stdin','listen-port','51821',data=secret)
        del secret
        self.keys[name]=wg('show','wgdp115','public-key')
        need(len(self.keys[name])==44)
        ip('addr','add',address,'dev','wgdp115')
        ip('link','set','wgdp115','mtu','1380','up')
    def setup(self):
        phase('OUTILS')
        need(os.geteuid()==0 and sys.version_info>=(3,12))
        for tool in ('ip','wg','nsenter'):
            need(shutil.which(tool,path=ENV['PATH']))
        phase('ISOLATION')
        self.allocate('g')
        phase('PASSERELLE')
        self.wireguard('g','10.78.0.1/24')
        for name,n,addr in [('a',1,'10.78.0.10'),('b',5,'10.78.0.11')]:
            phase('RESEAU-'+name.upper())
            self.allocate(name)
            # The parent currently occupies the client namespace. The short-lived
            # ip helper runs in the private gateway and places one veth end here.
            parent=str(os.getpid())
            target='/proc/self/fd/'+str(self.fds['g'])
            run('nsenter','--net='+target,'--','ip','link','add','dev','to'+name,'type','veth',
                'peer','name','uplink','netns',parent,keep=(self.fds['g'],))
            ip('addr','add','192.0.2.'+str(n+1)+'/30','dev','uplink')
            ip('link','set','uplink','up')
            self.wireguard(name,addr+'/32')
            self.select('g')
            ip('addr','add','192.0.2.'+str(n)+'/30','dev','to'+name)
            ip('link','set','to'+name,'up')
            self.select(name)
            wg('set','wgdp115','peer',self.keys['g'],'allowed-ips','10.78.0.1/32',
               'endpoint','192.0.2.'+str(n)+':51821')
            ip('route','add','10.78.0.1/32','dev','wgdp115','src',addr)
            need('dev wgdp115' in ip('route','get','10.78.0.1'))
        need(len(set(self.keys.values()))==3)
        phase('ROUTES')
        for name in ['g','a','b']:
            self.select(name)
            need(not ip('route','show','default') and not ip('-6','route','show','default'))
            expected={'lo','wgdp115'}|({'toa','tob'} if name=='g' else {'uplink'})
            need({x['ifname'] for x in json.loads(ip('-j','link','show'))}==expected)
        self.select('g')
        need(not wg('show','wgdp115','peers'))
    def allow(self):
        self.select('g')
        for name,addr in [('a','10.78.0.10'),('b','10.78.0.11')]:
            wg('set','wgdp115','peer',self.keys[name],'allowed-ips',addr+'/32')
        need(set(wg('show','wgdp115','peers').split())=={self.keys['a'],self.keys['b']})
    def udp(self,name,addr):
        self.select(name)
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        self.sockets.append(s)
        s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b'wgdp115\x00')
        s.bind((addr,41207))
        s.settimeout(4)
        return s
    def counters(self,name):
        self.select('g')
        key=self.keys[name]
        seen=dict(row.split() for row in wg('show','wgdp115','latest-handshakes').splitlines())
        need(int(seen[key])>0)
        entries={k:(int(rx),int(tx)) for k,rx,tx in (r.split() for r in wg('show','wgdp115','transfer').splitlines())}
        need(min(entries[key])>0)
        return sum(entries[key])
    def remove(self,name):
        self.select('g')
        wg('set','wgdp115','peer',self.keys[name],'remove')
        peers=set(wg('show','wgdp115','peers').split())
        need(peers==({self.keys['b']} if name=='a' else set()))
    def restart(self):
        # Allow a fresh client handshake even after a very fast first transfer.
        time.sleep(5.5)
        self.select('b')
        ip('link','set','wgdp115','down')
        self.select('g')
        ip('link','set','wgdp115','down')
        ip('link','set','wgdp115','up')
        need(wg('show','wgdp115','peers')==self.keys['b'])
        need(wg('show','wgdp115','public-key')==self.keys['g'])
        need('dev wgdp115' in ip('route','get','10.78.0.11'))
        self.select('b')
        ip('link','set','wgdp115','up')
        ip('route','replace','10.78.0.1/32','dev','wgdp115','src','10.78.0.11')
    def close(self):
        for s in self.sockets:
            s.close()
        for name in list(self.fds):
            self.select(name)
            devices={x['ifname'] for x in json.loads(ip('-j','link','show'))}
            if 'wgdp115' in devices:
                ip('link','delete','wgdp115')
            need(not wg('show','interfaces'))
        for fd in self.fds.values():
            os.close(fd)
        self.fds.clear()

def expect(command):
    need(sys.stdin.buffer.readline(96)==command.encode('ascii')+b'\n')

def reply(*args):
    print(*args,flush=True)

class Traffic:
    def __init__(self,net):
        self.net=net
        self.g=net.udp('g','10.78.0.1')
        self.dest=self.g.getsockname()
        self.phone={p:net.udp(p,ip) for p,ip in [('a','10.78.0.10'),('b','10.78.0.11')]}
        self.owner={s.getsockname():p for p,s in self.phone.items()}
        self.received={'a':0,'b':0}
    def batch(self,a,b):
        # Both requests are in flight before either reply is served.
        for i in range(max(a,b)):
            ready={p:os.urandom(16) for p,n in [('a',a),('b',b)] if i<n}
            for p,data in ready.items():
                need(self.phone[p].sendto(data,self.dest)==len(data))
            responses={}
            while ready:
                data,addr=self.g.recvfrom(2048)
                owner=self.owner[addr]
                need(ready.pop(owner)==data)
                body=os.urandom(1000)
                responses[owner]=body
                need(self.g.sendto(body,addr)==1000)
            for p,body in responses.items():
                data,addr=self.phone[p].recvfrom(2048)
                need(addr==self.dest and body==data)
                self.received[p]+=len(body)
    def tx(self,p):
        self.net.select(p)
        k,rx,tx=wg('show','wgdp115','transfer').split()
        need(k==self.net.keys['g'])
        return int(tx)
    def denied(self,p):
        # Require client-side encrypted traffic as well as server-side silence.
        before=self.tx(p)
        for _ in range(3):
            need(self.phone[p].sendto(os.urandom(16),self.dest)==16)
            need(not select.select([self.g,self.phone[p]],[],[],.3)[0])
        need(self.tx(p)>before)

def scenario(net):
    t=Traffic(net)
    reply('KEYS',net.keys['a'],net.keys['b'],net.keys['g'])
    phase('BOTH')
    expect('START')
    net.allow()
    t.batch(600,100)
    need(net.counters('a')>=600000 and net.counters('b')>=100000)
    reply('BOTH',t.received['a'],t.received['b'])
    phase('B FIRST HALF')
    expect('CONTINUE')
    t.batch(0,100)
    before=net.counters('b')
    reply('HALF',t.received['b'])
    phase('CUT A')
    def inspection():
        net.select('g')
        public=wg('show','wgdp115','public-key')
        need(public==net.keys['g'])
        peers=set(wg('show','wgdp115','peers').split())
        need(peers in ({net.keys['a'],net.keys['b']},{net.keys['b']}))
        allowed={row.split()[0]:row.split()[1:] for row in wg('show','wgdp115','allowed-ips').splitlines()}
        need(set(allowed)==peers and allowed[net.keys['b']]==['10.78.0.11/32'])
        if net.keys['a'] not in peers:
            return 'absent'
        target=allowed[net.keys['a']]
        if target==['10.78.0.10/32']:
            return 'active'
        need(target in ([],['(none)']))
        return 'blocked'

    # Keep the other client live throughout three controlled process deaths.
    # Only these fixed operations are accepted on the private parent pipe.
    probes=0
    for _ in range(48):
        command=sys.stdin.buffer.readline(32)
        if command==b'READ\n':
            phase('DRIVER READ')
            status=inspection()
            reply('VIEW',net.keys['g'],net.keys['a'],status)
        elif command==b'BLOCK\n':
            phase('DRIVER BLOCK')
            need(inspection()=='active')
            wg('set','wgdp115','peer',net.keys['a'],'allowed-ips','')
            need(inspection()=='blocked')
            reply('BLOCKED')
        elif command==b'REMOVE\n':
            phase('DRIVER REMOVE')
            need(inspection()=='blocked')
            net.remove('a')
            need(inspection()=='absent')
            reply('REMOVED')
        elif command==b'PROBE\n':
            phase('DRIVER PROBE')
            need(inspection()==('blocked' if probes==0 else 'absent'))
            t.denied('a')
            t.batch(0,25)
            need(net.counters('b')>before)
            before=net.counters('b')
            probes+=1
            reply('PROBE',probes,t.received['b'])
            if probes==4:
                break
        else:
            raise RuntimeError('control')
    need(probes==4 and t.received['b']==300000 and inspection()=='absent')
    phase('RESTART')
    expect('RESTART')
    net.restart()
    t.denied('a')
    reply('READY_B')
    phase('B LAST SEGMENT')
    expect('FINISH_B')
    t.batch(0,500)
    need(net.counters('b')>=500000)
    need(t.received=={'a':600000,'b':800000})
    reply('FULL',t.received['b'])
    phase('CUT B')
    expect('CUT_B')
    net.remove('b')
    t.denied('b')
    reply('EMPTY')

def main():
    os.umask(0o077)
    signal.alarm(100)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    net=Networks()
    try:
        net.setup()
        scenario(net)
    finally:
        phase('CLEANUP '+STAGE)
        net.close()
    reply('CLEAN')

if __name__=='__main__':
    try:
        main()
    except Exception:
        reply('FAIL',STAGE)
        sys.exit(1)
