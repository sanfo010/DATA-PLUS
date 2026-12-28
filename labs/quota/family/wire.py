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
    def udp(self,name,addr,port=41207):
        self.select(name)
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        self.sockets.append(s)
        s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b'wgdp115\x00')
        s.bind((addr,port))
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

class Routed(Networks):
    """Three disjoint /30 links. The router never owns a WireGuard key."""
    # endpoint, next hop, tunnel address
    links={
        'g':('192.0.2.2','192.0.2.1','10.78.0.1'),
        'a':('198.51.100.2','198.51.100.1','10.78.0.10'),
        'b':('203.0.113.2','203.0.113.1','10.78.0.11'),
    }

    port='51821'

    def destination(self,target):
        return self.links[target][0]

    def configure_client(self):
        wg('set','wgdp115','peer',self.keys['g'],'allowed-ips','10.78.0.1/32',
           'endpoint',self.destination('g')+':'+self.port)

    def router_devices(self):
        return {'lo','tog','toa','tob'}|({'tox'} if 'x' in self.fds else set())

    def home_endpoint(self,p):
        return self.links[p][0]+':51821'

    def inventory(self):
        for name in ('g','a','b','r'):
            self.select(name)
            expected=self.router_devices() if name=='r' else {'lo','wgdp115','uplink'}
            need({i['ifname'] for i in json.loads(ip('-j','link','show'))}==expected)
            for family in ('-4','-6'):
                need(not ip(family,'route','show','default'))
            if name=='r':
                need(not wg('show','interfaces'))
            else:
                for target in (('a','b') if name=='g' else ('g',)):
                    routes=json.loads(ip('-j','route','get',self.destination(target)))
                    need(len(routes)==1 and routes[0]['dev']=='uplink')
                    need(routes[0]['gateway']==self.links[name][1])
                    need('dev wgdp115' in ip('route','get',self.links[target][2]))

    def forward(self,enabled):
        # Write only inside our disposable router. No uplink to the host exists.
        self.select('r')
        need(os.stat('/proc/self/ns/net').st_ino!=self.original)
        need({i['ifname'] for i in json.loads(ip('-j','link','show'))}==self.router_devices())
        need(not ip('route','show','default'))
        with open('/proc/sys/net/ipv4/ip_forward','w') as f:
            f.write('1\n' if enabled else '0\n')
        with open('/proc/sys/net/ipv4/ip_forward') as f:
            need(int(f.read())==int(enabled))

    def setup(self):
        phase('ROUTED TOOLS')
        need(os.geteuid()==0 and sys.version_info>=(3,12))
        for tool in ('ip','wg','nsenter'):
            need(shutil.which(tool,path=ENV['PATH']))
        self.allocate('r')
        fd=self.fds['r']
        for name,(outer,hop,inner) in self.links.items():
            phase('LINK '+name.upper())
            self.allocate(name)
            run('nsenter','--net=/proc/self/fd/'+str(fd),'--','ip','link','add','dev','to'+name,
                'type','veth','peer','name','uplink','netns',str(os.getpid()),keep=(fd,))
            ip('addr','add',outer+'/30','dev','uplink')
            ip('link','set','uplink','up')
            self.wireguard(name,inner+('/24' if name=='g' else '/32'))
            for target in (('a','b') if name=='g' else ('g',)):
                ip('route','add',self.destination(target)+'/32','via',hop,'dev','uplink')
            if name!='g':
                self.configure_client()
                ip('route','add','10.78.0.1/32','dev','wgdp115','src',inner)
            self.select('r')
            ip('addr','add',hop+'/30','dev','to'+name)
            ip('link','set','to'+name,'up')
        phase('ROUTED INVENTORY')
        need(len(set(self.keys.values()))==3)
        self.inventory()
        self.select('g')
        need(not wg('show','wgdp115','peers'))
        phase('ROUTER FORWARD')
        self.enable_router()

    def enable_router(self):
        self.forward(True)

    def counts(self):
        self.select('r')
        result={}
        for row in json.loads(ip('-j','-s','link','show')):
            if row['ifname']!='lo':
                stats=row.get('stats64') or row['stats']
                result[row['ifname']]={k:stats[k]['bytes'] for k in ('rx','tx')}
        return result

    def pause(self):
        ip('route','add','blackhole',self.destination('g')+'/32')

    def resume(self):
        ip('route','del','blackhole',self.destination('g')+'/32')

    def first_transfer(self,t):
        phase('ROUTED EXCHANGE')
        start=self.counts()
        t.batch(100,50)
        need(t.received=={'a':100000,'b':50000})
        self.select('g')
        peers=dict(row.split() for row in wg('show','wgdp115','endpoints').splitlines())
        need(peers=={self.keys[p]:self.home_endpoint(p) for p in ('a','b')})
        need(self.counters('a')>=100000 and self.counters('b')>=50000)
        # Temporarily discard the outer packets to the home at the router.
        # A direct link or a hidden shortcut would make the silence check fail.
        phase('ROUTED OUTAGE')
        before=self.counts()
        self.pause()
        try:
            for p in ('a','b'):
                t.denied(p)
            after=self.counts()
            for port in ('toa','tob'):
                need(after[port]['rx']>before[port]['rx'])
            need(t.received=={'a':100000,'b':50000})
        finally:
            self.select('r')
            self.resume()
        reply('OUTAGE 100000 50000')
        phase('ROUTED RESUME')
        expect('RESUME')
        t.batch(500,50)
        end=self.counts()
        for port,n in [('tog',700000),('toa',600000),('tob',100000)]:
            direction='rx' if port=='tog' else 'tx'
            need(end[port][direction]-start[port][direction]>=n)
        self.inventory()

    def close(self):
        if 'r' in self.fds:
            self.select('r')
            devices={i['ifname'] for i in json.loads(ip('-j','link','show'))}
            if devices==self.router_devices():
                self.forward(False)
            for port in ('tog','toa','tob','tox'):
                if port in devices:
                    ip('link','delete',port)
            need([i['ifname'] for i in json.loads(ip('-j','link','show'))]==['lo'])
        super().close()

class HomeNat(Routed):
    """One disposable IPv4 box. Only its external endpoint is known to clients."""
    links={**Routed.links,'g':('10.118.0.2','10.118.0.1','10.78.0.1')}
    external='192.0.2.18'
    port='41818'
    installed=False

    def destination(self,target):
        return self.external if target=='g' else self.links[target][0]

    def box(self,*args,data=None):
        self.select('r')
        need(os.stat('/proc/self/ns/net').st_ino!=self.original)
        need({i['ifname'] for i in json.loads(ip('-j','link','show'))}==self.router_devices())
        need(not ip('route','show','default'))
        return run('nft',*args,data=data)

    def apply(self,script):
        self.box('-f','-',data=(script+'\n').encode('ascii'))

    def packets(self,name):
        entries=json.loads(self.box('-j','list','counter','ip','dp118',name))['nftables']
        counters=[e['counter'] for e in entries if 'counter' in e]
        need(len(counters)==1 and counters[0]['name']==name)
        return counters[0]['packets']

    def setup(self):
        need(shutil.which('nft',path=ENV['PATH']))
        super().setup()

    def enable_router(self):
        phase('NAT ISOLATION')
        for p in ('a','b'):
            self.select(p)
            result=sp.run(['ip','route','get',self.links['g'][0]],env=ENV,timeout=5,
                          stdout=sp.PIPE,stderr=sp.PIPE)
            need(result.returncode!=0 and b'Network is unreachable' in result.stderr)
        self.select('r')
        ip('addr','add',self.external+'/32','dev','lo')
        self.rules()
        self.installed=True
        self.forward(True)

    def rules(self):
        phase('NAT FILTER')
        self.apply("""
table ip dp118 {
    counter blocked_a {}
    counter blocked_b {}
    counter other_port {}
    counter dp_mapped {}
    counter dp_inbound {}
    counter dp_outbound {}
    counter dp_paused {}
    chain local_in {
        type filter hook input priority filter; policy drop;
        iifname "toa" ip daddr 192.0.2.18 udp dport 41818 counter name blocked_a drop
        iifname "tob" ip daddr 192.0.2.18 udp dport 41818 counter name blocked_b drop
        ip daddr 192.0.2.18 udp dport 41819 counter name other_port drop
    }
    chain preroute118 {
        type nat hook prerouting priority dstnat; policy accept;
    }
    chain gate {
        type filter hook forward priority -10; policy accept;
    }
    chain transit {
        type filter hook forward priority filter; policy drop;
        iifname { "toa", "tob" } oifname "tog" ct status dnat ip daddr 10.118.0.2 udp dport 51821 counter name dp_inbound accept
        iifname "tog" oifname { "toa", "tob" } ct state established ct status dnat ip saddr 10.118.0.2 udp sport 51821 counter name dp_outbound accept
    }
}
""")

    def check_closed(self,t):
        phase('NAT CLOSED')
        for p in ('a','b'):
            need(t.phone[p].sendto(os.urandom(16),t.dest)==16)
        need(not select.select([t.g,*t.phone.values()],[],[],0.7)[0])
        for p in ('a','b'):
            need(self.packets('blocked_'+p)>0)
            self.select(p)
            # Discard the blocked handshake and its pending test datagram.
            wg('set','wgdp115','peer',self.keys['g'],'remove')
            need(not wg('show','wgdp115','peers'))
        self.select('g')
        seen=dict(row.split() for row in wg('show','wgdp115','latest-handshakes').splitlines())
        need(seen=={self.keys[p]:'0' for p in ('a','b')})
        need(self.packets('dp_inbound')==self.packets('dp_outbound')==0)
        reply('CLOSED 0 0')

    def closed(self,t):
        self.check_closed(t)
        expect('MAP')
        phase('NAT MAPPING')
        self.apply('add rule ip dp118 preroute118 iifname { "toa", "tob" } ip daddr 192.0.2.18 udp dport 41818 counter name dp_mapped dnat to 10.118.0.2:51821')
        for p in ('a','b'):
            self.select(p)
            self.configure_client()
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:
                probe.bind((self.links[p][0],0))
                need(probe.sendto(os.urandom(16),(self.external,41819))==16)
        time.sleep(.2)
        need(self.packets('other_port')==2)

    def pause(self):
        phase('NAT PAUSE')
        need(self.packets('dp_mapped')>=2 and self.packets('dp_inbound')>0 and self.packets('dp_outbound')>0)
        for p in ('a','b'):
            self.select(p)
            need(wg('show','wgdp115','endpoints').split()==[self.keys['g'],self.external+':'+self.port])
        # Filtering also stops packets belonging to existing conntrack entries.
        self.apply('add rule ip dp118 gate counter name dp_paused drop')

    def resume(self):
        phase('NAT RESUME')
        need(self.packets('dp_paused')>=6)
        self.apply('flush chain ip dp118 gate')

    def first_transfer(self,t):
        self.closed(t)
        super().first_transfer(t)

    def close(self):
        try:
            if self.installed:
                self.forward(False)
                self.apply('delete table ip dp118')
                tables=json.loads(self.box('-j','list','tables'))['nftables']
                need(all(e.get('table',{}).get('name')!='dp118' for e in tables))
                self.installed=False
        finally:
            super().close()

class Relayed(HomeNat):
    """No inbound mapping. The home starts both flows to a separate relay."""
    relay='192.0.2.22'
    ports={'a':'41901','b':'41902'}
    child=None
    control=None

    def rules(self):
        phase('RELAY LINK')
        fd=self.fds['r']
        self.allocate('x')
        run('nsenter','--net=/proc/self/fd/'+str(fd),'--','ip','link','add','dev','tox',
            'type','veth','peer','name','uplink','netns',str(os.getpid()),keep=(fd,))
        ip('addr','add',self.relay+'/30','dev','uplink')
        ip('link','set','uplink','up')
        for p in ('a','b'):
            ip('route','add',self.links[p][0]+'/32','via','192.0.2.21','dev','uplink')
        need(not wg('show','interfaces'))
        need(not ip('route','show','default') and not ip('-6','route','show','default'))
        need({i['ifname'] for i in json.loads(ip('-j','link','show'))}=={'lo','uplink'})
        self.select('r')
        ip('addr','add','192.0.2.21/30','dev','tox')
        ip('link','set','tox','up')
        for p in ('g','a','b'):
            self.select(p)
            ip('route','add',self.relay+'/32','via',self.links[p][1],'dev','uplink')
        phase('RELAY FILTER')
        self.apply("""
table ip dp118 {
    counter blocked_a {}
    counter blocked_b {}
    counter dp_inbound {}
    counter dp_outbound {}
    counter dp_source {}
    chain local_in {
        type filter hook input priority filter; policy drop;
        iifname "toa" ip daddr 192.0.2.18 udp dport 41818 counter name blocked_a drop
        iifname "tob" ip daddr 192.0.2.18 udp dport 41818 counter name blocked_b drop
    }
    chain post119 {
        type nat hook postrouting priority srcnat; policy accept;
        iifname "tog" oifname "tox" ip saddr 10.118.0.2 ip daddr 192.0.2.22 udp sport 51821 udp dport {41901,41902} counter name dp_source snat to 192.0.2.21:51821
    }
    chain transit {
        type filter hook forward priority filter; policy drop;
        iifname "tog" oifname "tox" ip saddr 10.118.0.2 ip daddr 192.0.2.22 udp sport 51821 udp dport {41901,41902} counter name dp_outbound accept
        iifname "tox" oifname "tog" ct state established ct status snat ip saddr 192.0.2.22 ip daddr 10.118.0.2 udp sport {41901,41902} udp dport 51821 counter name dp_inbound accept
        iifname { "toa","tob" } oifname "tox" ip daddr 192.0.2.22 udp dport {41901,41902} accept
        iifname "tox" oifname { "toa","tob" } ip saddr 192.0.2.22 udp sport {41901,41902} udp dport 51821 accept
    }
}
""")

    def rpc(self,command):
        self.control.sendall(command)
        values=list(map(int,self.control.recv(256).split()))
        need(len(values)==8 and min(values)>=0)
        return [values[:4],values[4:]]

    def launch(self):
        phase('RELAY PROCESS')
        self.select('x')
        self.control,other=socket.socketpair(type=socket.SOCK_SEQPACKET)
        self.control.settimeout(4)
        with other,open(os.path.join(os.path.dirname(__file__),'relay.py'),'rb') as script:
            self.child=sp.Popen(['/usr/bin/python3','-I','-B','-S','-u','-',str(other.fileno())],
                                stdin=script,stdout=sp.DEVNULL,stderr=sp.DEVNULL,env=ENV,cwd='/',
                                user=65534,group=65534,extra_groups=[],pass_fds=(other.fileno(),))
        need(self.control.recv(32)==b'READY')

    def closed(self,t):
        self.check_closed(t)
        expect('RELAY')
        self.launch()
        phase('RELAY GUARD')
        # Both clients try the channel assigned to the other before any home flow.
        for p,wrong in [('a','b'),('b','a')]:
            self.select(p)
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:
                probe.bind((self.links[p][0],0))
                need(probe.sendto(os.urandom(48),(self.relay,int(self.ports[wrong])))==48)
        time.sleep(.2)
        need(self.rpc(b'STATS')==[[0,0,0,1],[0,0,0,1]])
        for p in ('a','b'):
            self.select(p)
            wg('set','wgdp115','peer',self.keys['g'],'allowed-ips','10.78.0.1/32',
               'endpoint',self.relay+':'+self.ports[p])
        phase('RELAY INIT')
        self.select('g')
        for p in ('a','b'):
            wg('set','wgdp115','peer',self.keys[p],'endpoint',self.home_endpoint(p),
               'persistent-keepalive','10')
        for _ in range(30):
            stats=self.rpc(b'STATS')
            if all(min(row[:2])>0 for row in stats):
                break
            time.sleep(.1)
        need(all(min(row[:2])>0 for row in stats))
        need(self.packets('dp_source')>=2 and self.packets('dp_inbound')>0 and self.packets('dp_outbound')>0)

    def home_endpoint(self,p):
        return self.relay+':'+self.ports[p]

    def pause(self):
        phase('RELAY PAUSE')
        for p in ('a','b'):
            self.select(p)
            need(wg('show','wgdp115','endpoints').split()==[self.keys['g'],self.home_endpoint(p)])
        self.frozen=self.rpc(b'PAUSE')
        for row,n in zip(self.frozen,[100,50]):
            need(min(row[:2])>=n and row[2]==0 and row[3]==1)

    def resume(self):
        phase('RELAY RESUME')
        for old,new in zip(self.frozen,self.rpc(b'RESUME')):
            need(old[:2]==new[:2] and new[2]>=3 and new[3]==1)

    def close(self):
        try:
            if self.control:
                self.control.close()
            if self.child:
                try:
                    need(self.child.wait(timeout=3)==0)
                except sp.TimeoutExpired:
                    self.child.kill()
                    self.child.wait()
                    raise
        finally:
            super().close()

class Automatic(Relayed):
    """Network fixture and bounded commands. Only the Node selector chooses paths."""
    def rules(self):
        super().rules()
        phase('AUTO RULES')
        self.apply("""
add counter ip dp118 direct_ok
add counter ip dp118 direct_lost
add chain ip dp118 pre120 { type nat hook prerouting priority dstnat; policy accept; }
add chain ip dp118 gate120 { type filter hook forward priority -10; policy accept; }
add rule ip dp118 pre120 iifname "toa" ip daddr 192.0.2.18 udp dport 41818 dnat to 10.118.0.2:51821
add rule ip dp118 transit iifname "toa" oifname "tog" ct status dnat ip daddr 10.118.0.2 udp dport 51821 counter name direct_ok accept
add rule ip dp118 transit iifname "tog" oifname "toa" ct state established ct status dnat ip saddr 10.118.0.2 udp sport 51821 accept
""")

    @staticmethod
    def exchange(src,dst,timeout):
        # Separate control sockets, bound to the tunnel. Never count probes as data.
        challenge=os.urandom(24)
        need(src.sendto(challenge,dst.getsockname())==len(challenge))
        if not select.select([dst],[],[],timeout)[0]:
            return False
        data,sender=dst.recvfrom(128)
        need(sender==src.getsockname() and data==challenge)
        need(dst.sendto(data,sender)==len(data))
        if not select.select([src],[],[],timeout)[0]:
            return False
        data,sender=src.recvfrom(128)
        need(sender==dst.getsockname() and data==challenge)
        return True

    def change(self,p):
        phase('AUTO CHANGE '+p.upper())
        need(p not in self.changed and self.misses[p]==3)
        self.select('g')
        need(self.keys[p] in wg('show','wgdp115','peers').split())
        self.select(p)
        key,stamp=wg('show','wgdp115','latest-handshakes').split()
        need(key==self.keys['g'])
        if stamp=='0':
            # No session was established on this leg. Drop queued health probes.
            wg('set','wgdp115','peer',key,'remove')
            wg('set','wgdp115','peer',key,'allowed-ips','10.78.0.1/32',
               'endpoint',self.home_endpoint(p))
        else:
            # Retain the live tunnel, device key and quota reservation.
            wg('set','wgdp115','peer',key,'endpoint',self.home_endpoint(p))
        self.select('g')
        wg('set','wgdp115','peer',self.keys[p],'endpoint',self.home_endpoint(p))
        phase('AUTO OUTBOUND '+p.upper())
        need(self.exchange(self.hub,self.health[p],3))
        self.changed.add(p)
        self.misses[p]=0

    def commands(self,until):
        for _ in range(24):
            line=sys.stdin.buffer.readline(32)
            if line==until:
                return
            need(line in (b'CHECK A\n',b'CHECK B\n',b'SWITCH A\n',b'SWITCH B\n'))
            p=chr(line[-2]).lower()
            if line.startswith(b'CHECK'):
                phase('AUTO CHECK '+p.upper())
                ok=self.exchange(self.health[p],self.hub,.5)
                self.misses[p]=0 if ok else self.misses[p]+1
                reply('LIVE' if ok else 'TIMEOUT',p.upper())
            else:
                self.change(p)
                reply('CHANGED',p.upper())
        raise RuntimeError('control')

    def first_transfer(self,t):
        self.launch()
        phase('AUTO START')
        self.changed=set()
        self.misses={'a':0,'b':0}
        self.hub=self.udp('g',self.links['g'][2],41209)
        self.health={p:self.udp(p,self.links[p][2],41209) for p in ('a','b')}
        reply('PATHS')
        self.commands(b'FIRST\n')
        phase('AUTO MIXED')
        need(self.changed=={'b'} and self.packets('blocked_b')>0)
        need(self.packets('direct_ok')>0 and self.packets('dp_source')>=1)
        t.batch(100,50)
        stats=self.rpc(b'STATS')
        need(stats[0]==[0,0,0,0] and min(stats[1][:2])>=50)
        self.select('g')
        endpoints=dict(row.split() for row in wg('show','wgdp115','endpoints').splitlines())
        need(endpoints=={self.keys['a']:self.links['a'][0]+':51821',self.keys['b']:self.home_endpoint('b')})
        self.select('a')
        stamp=wg('show','wgdp115','latest-handshakes').split()[1]
        need(stamp!='0')
        phase('AUTO INTERRUPT')
        # Block the existing direct path without interrupting the relay.
        self.apply("""
add rule ip dp118 gate120 iifname "toa" oifname "tog" counter name direct_lost drop
add rule ip dp118 gate120 iifname "tog" oifname "toa" drop
""")
        reply('PARTIAL',t.received['a'],t.received['b'])
        self.commands(b'FINISH\n')
        phase('AUTO VERIFY')
        need(self.packets('direct_lost')>=3 and self.changed=={'a','b'})
        need(self.packets('dp_source')>=2)
        self.select('a')
        need(wg('show','wgdp115','latest-handshakes').split()[1]==stamp)
        self.select('g')
        endpoints=dict(row.split() for row in wg('show','wgdp115','endpoints').splitlines())
        need(endpoints=={self.keys[p]:self.home_endpoint(p) for p in ('a','b')})
        t.batch(500,50)
        final=self.rpc(b'STATS')
        need(min(final[0][:2])>=500 and min(final[1][:2])>=100)
        need(all(row[2:]==[0,0] for row in final))
        self.inventory()

class Continuous(Automatic):
    """Inject two transport losses. The external selector is not told when."""
    def retry_direct(self):
        phase('RETURN PROBE')
        need('a' in self.changed)
        self.select('a')
        wg('set','wgdp115','peer',self.keys['g'],'endpoint',self.external+':'+self.port)
        if self.exchange(self.health['a'],self.hub,.5):
            self.changed.remove('a')
            return True
        # Retain the established relay leg on an unsuccessful attempt.
        self.select('a')
        wg('set','wgdp115','peer',self.keys['g'],'endpoint',self.home_endpoint('a'))
        self.select('g')
        wg('set','wgdp115','peer',self.keys['a'],'endpoint',self.home_endpoint('a'))
        return False

    def block(self,t,n):
        phase('NUMBERED BLOCK')
        need(n==self.ack+1 and 1<=n<=600)
        control=self.transfer_id+n.to_bytes(4,'big')
        phone=t.phone['a']
        addr=phone.getsockname()
        need(phone.sendto(control,t.dest)==len(control))
        need(t.g.recvfrom(128)==(control,addr))
        if n==101 and not self.interrupted:
            phase('DATA LOSS')
            need(self.rpc(b'STATS')[0]==[0,0,0,0])
            self.apply("""
add counter ip dp118 payload_lost
add counter ip dp118 ack_lost
add chain ip dp118 ack121 { type filter hook forward priority -11; policy accept; }
add rule ip dp118 gate120 iifname "toa" oifname "tog" counter name direct_lost drop
add rule ip dp118 gate120 iifname "tog" oifname "toa" counter name payload_lost drop
""")
            self.interrupted=True
        payload=self.blocks[n-1]
        need(t.g.sendto(control+payload,addr)==len(control)+1000)
        if not select.select([phone],[],[],.5)[0]:
            return False
        frame,source=phone.recvfrom(2048)
        need(source==t.dest and frame==control+payload)
        if len(self.accepted)==n-1:
            self.accepted.append(frame[len(control):])
            t.received['a']+=1000
        else:
            need(len(self.accepted)==n and self.accepted[-1]==payload)
            self.duplicates+=1
        lose=n==180 and not self.ack_fault
        if lose:
            phase('ACK LOSS')
            self.ack_fault=True
            self.apply('add rule ip dp118 ack121 iifname "toa" oifname "tox" udp sport 51821 udp dport 41901 counter name ack_lost drop')
        ack=b'ACK'+control
        need(phone.sendto(ack,t.dest)==len(ack))
        if lose:
            need(not select.select([t.g],[],[],.5)[0])
            self.apply('flush chain ip dp118 ack121')
            return False
        if not select.select([t.g],[],[],.5)[0]:
            return False
        need(t.g.recvfrom(128)==(ack,addr))
        self.ack=n
        if n%6==0:
            t.batch(0,1)
        if n==260:
            phase('DIRECT RESTORED')
            need('a' in self.changed and self.packets('direct_lost')>=4)
            self.apply('flush chain ip dp118 gate120')
        if n in (100,250,400,600):
            self.select('g')
            peer=dict(row.split() for row in wg('show','wgdp115','endpoints').splitlines())
            endpoint=self.home_endpoint('a') if n==250 else self.links['a'][0]+':51821'
            need(peer=={self.keys['a']:endpoint,self.keys['b']:self.home_endpoint('b')})
            if n==400:
                self.back=self.rpc(b'STATS')[0][:2]
        return True

    def first_transfer(self,t):
        self.launch()
        self.changed=set()
        self.misses={'a':0,'b':0}
        self.hub=self.udp('g',self.links['g'][2],41209)
        self.health={p:self.udp(p,self.links[p][2],41209) for p in ('a','b')}
        self.transfer_id=os.urandom(16)
        self.blocks=[os.urandom(1000) for _ in range(600)]
        self.accepted=[]
        self.interrupted=self.ack_fault=False
        self.ack=self.duplicates=0
        self.back=None
        reply('PATHS')
        for _ in range(700):
            line=sys.stdin.buffer.readline(32)
            if line==b'END\n':
                break
            if line.startswith(b'BLOCK '):
                n=int(line.split()[1])
                reply('ACK' if self.block(t,n) else 'TIMEOUT',n)
            elif line==b'DIRECT A\n':
                reply('DIRECT A' if self.retry_direct() else 'RELAY A')
            elif line==b'HEALTH\n':
                self.commands(b'DONE\n')
                reply('CHECKED')
            else:
                raise RuntimeError('Unexpected command')
        phase('CONTINUITY VERIFICATION')
        need(self.ack==600 and self.duplicates==1 and self.accepted==self.blocks)
        need(self.packets('payload_lost')>=1 and self.packets('ack_lost')>=1)
        need(self.changed=={'b'} and t.received=={'a':600000,'b':100000})
        stats=self.rpc(b'STATS')
        need(self.back==stats[0][:2] and min(self.back)>=200 and min(stats[1][:2])>=100)
        self.inventory()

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
    if isinstance(net,Routed):
        net.first_transfer(t)
    else:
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
    modes={():Networks,('--routed',):Routed,('--nat',):HomeNat,('--relay',):Relayed,('--auto',):Automatic,('--continuous',):Continuous}
    net=modes[tuple(sys.argv[1:])]()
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
