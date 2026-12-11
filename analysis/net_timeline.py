#!/usr/bin/env python3
"""Split a two-party session's wall time by cause from both ends' PQTLSN_NET_TRACE files.
usage: timeline.py <prover-trace> <notary-trace> [session-index-in-notary-trace]
At each instant the prover and the notary are each waiting in a receive (W), inside a send (S) or
neither (C: computing, or busy outside the link). Both waiting: bytes are in flight (the first
one-way latency of each such stretch is counted as latency, the rest as bandwidth). A send that
blocks is bandwidth. One waiting, the other not: the other's work."""
import sys, bisect
def parse(path):
    ev=[]
    for l in open(path):
        f=l.split()
        if f[1]=='P': ev.append((int(f[0]),'P',f[2]))
        else: ev.append((int(f[0]),f[1],int(f[2]),int(f[3]),int(f[4]),int(f[5])))
    return ev
def sessions(ev):
    out=[];cur=None
    for e in ev:
        if e[1]=='P' and e[2]=='links':
            # a notary reads the phase's name before it marks the phase: that receive is this session's
            first=[cur.pop()] if cur and cur[-1][1]=='R' else []
            if out and out[-1] is None: out.pop()
            cur=first;out.append(cur)
        elif cur is None and e[1]=='R': cur=[];out.append(None)
        if cur is not None: cur.append(e)
    return out
P=sessions(parse(sys.argv[1]))[0]
N=sessions(parse(sys.argv[2]))[int(sys.argv[3]) if len(sys.argv)>3 else 0]
def frames(ev,k): return [e for e in ev if e[1]==k]
ps,pr,ns,nr=frames(P,'S'),frames(P,'R'),frames(N,'S'),frames(N,'R')
assert len(ps)==len(nr) and len(ns)==len(pr),(len(ps),len(nr),len(ns),len(pr))
assert all(a[4]==b[4] for a,b in zip(ps,nr)) and all(a[4]==b[4] for a,b in zip(ns,pr))
# one-way delays as the two clocks read them; a receive that waited saw the frame arrive
d_pn=min(r[0]-s[0] for s,r in zip(ps,nr) if r[5]>2000 and s[4]<2000)
d_np=min(r[0]-s[0] for s,r in zip(ns,pr) if r[5]>2000 and s[4]<2000)
L=(d_pn+d_np)//2; off=(d_pn-d_np)//2
def states(ev,shift):
    iv=[]  # (start,end,state)
    for e in ev:
        if e[1] in 'SR':
            t=e[0]-shift; iv.append((t-e[5],t,'W' if e[1]=='R' else 'S'))
    return iv
pi,ni=states(P,0),states(N,off)
t0=P[0][0]; t1=max(e[0] for e in P)
marks=[(e[0],e[2]) for e in P if e[1]=='P']+[(t1,None)]
cuts=sorted(set([t0,t1]+[x for a,b,_ in pi+ni for x in (a,b) if t0<=x<=t1]+[m[0] for m in marks]))
def state_at(iv,starts,t):
    i=bisect.bisect_right(starts,t)-1
    while i>=0:
        a,b,s=iv[i]
        if a<=t<b: return s
        if b<=t and i<len(iv): break
        i-=1
    return 'C'
pi.sort(); ni.sort(); pst=[a for a,_,_ in pi]; nst=[a for a,_,_ in ni]
seg=[]
for a,b in zip(cuts,cuts[1:]):
    if b<=a: continue
    m=(a+b)//2; p=state_at(pi,pst,m); n=state_at(ni,nst,m)
    if p=='S' or n=='S': c='bandwidth'
    elif p=='W' and n=='W': c='flight'
    elif p=='W': c='notary'
    elif n=='W': c='prover'
    else: c='both'
    seg.append([a,b,c])
# a stretch in flight: its first L is latency, the rest bandwidth
out=[];run=0
for a,b,c in seg:
    if c!='flight': run=0; out.append((a,b,c)); continue
    lat=max(0,min(b-a,L-run)); run+=b-a
    if lat>0: out.append((a,a+lat,'latency'))
    if b-a>lat: out.append((a+lat,b,'bandwidth'))
cols=['latency','bandwidth','prover','notary','both']
print(f"one-way latency {L/1000:.1f} ms (clock offset {off/1000:.1f} ms); session {(t1-t0)/1e6:.2f} s")
print(f"  {'phase':<17}{'wall ms':>9}{'flights':>8}{'up B':>10}{'down B':>10}"+''.join(f"{c+' ms':>14}" for c in cols))
tot=dict.fromkeys(cols,0); tf=tu=td=0
for (ma,name),(mb,_) in zip(marks,marks[1:]):
    acc=dict.fromkeys(cols,0)
    for a,b,c in out:
        lo,hi=max(a,ma),min(b,mb)
        if hi>lo: acc[c]+=hi-lo
    inph=[e for e in P if ma<=e[0]<=mb and e[1] in 'SR']
    up=sum(e[4] for e in inph if e[1]=='S'); down=sum(e[4] for e in inph if e[1]=='R')
    depths=[e[3] for e in inph]; fl=(max(depths)-min(depths)+1) if depths else 0
    print(f"  {name:<17}{(mb-ma)/1000:>9.0f}{fl:>8}{up:>10}{down:>10}"+''.join(f"{acc[c]/1000:>14.0f}" for c in cols))
    for c in cols: tot[c]+=acc[c]
    tf+=fl;tu+=up;td+=down
w=(t1-t0)
print(f"  {'total':<17}{w/1000:>9.0f}{tf:>8}{tu:>10}{td:>10}"+''.join(f"{tot[c]/1000:>14.0f}" for c in cols))
print(f"  {'share':<17}{'':>9}{'':>8}{'':>10}{'':>10}"+''.join(f"{100*tot[c]/w:>13.0f}%" for c in cols))
