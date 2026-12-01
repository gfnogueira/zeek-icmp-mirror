import struct, sys
def csum(b):
    if len(b)%2: b+=b'\0'
    s=sum(struct.unpack('!%dH'%(len(b)//2),b)); s=(s&0xffff)+(s>>16); s=(s&0xffff)+(s>>16); return ~s&0xffff
def pkt(src,dst,typ,ident,seq,payload):
    icmp=struct.pack('!BBHHH',typ,0,0,ident,seq)+payload
    icmp=icmp[:2]+struct.pack('!H',csum(icmp))+icmp[4:]
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(icmp),0,0,64,1,0,src,dst)
    ip=ip[:10]+struct.pack('!H',csum(ip))+ip[12:]
    return b'\0'*12+b'\x08\x00'+ip+icmp
a=bytes([10,0,0,1]); b=bytes([1,1,1,1])
out=[]; t=1700000000.0
for size,n in ((56,5),(1400,3)):
    for seq in range(n):
        p=bytes((i%256) for i in range(size))
        out.append((t,pkt(a,b,8,77,seq,p))); t+=.01
        out.append((t,pkt(b,a,0,77,seq,p))); t+=.99
with open(sys.argv[1],'wb') as f:
    f.write(struct.pack('<IHHiIII',0xa1b2c3d4,2,4,0,0,65535,1))
    for ts,d in out:
        f.write(struct.pack('<IIII',int(ts),int((ts%1)*1e6),len(d),len(d))+d)
