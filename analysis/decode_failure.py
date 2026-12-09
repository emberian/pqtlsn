# Exhaustive check of the "local rounding" decode and exact failure probabilities.
import numpy as np, math
from fractions import Fraction
q=3329
def dec(w): return (q < 4*w) & (4*w < 3*q)
w1=np.arange(q)[:,None]; w2=np.arange(q)[None,:]
w=(w1+w2)%q
res={}
for k in range(2,11):
    M=1<<k
    r=lambda x:((2*M*x+q)//(2*q))%M          # round(M*x/q) mod M
    u=(r(w1)+r(w2))%M
    bit=((u>>(k-1))^(u>>(k-2)))&1 if k>=2 else None
    bad=bit!=dec(w)
    # worst distance from a decode boundary (q/4, 3q/4) at which a disagreement occurs, in units of 1/4
    d=np.minimum(np.abs(4*w-q),np.abs(4*w-3*q))/4.0
    res[k]=(int(bad.sum()), float(d[bad].max()) if bad.any() else 0.0, q/M)
    print(f"k={k} M={M:5d} disagreements={bad.sum():8d}/{q*q}  max dist-from-boundary of a disagreement={res[k][1]:8.2f}  bound q/2^k={q/M:8.2f}")
# exact ML-KEM decryption-noise distribution (per coefficient), standard Kyber failure analysis
def cbd(eta):
    d={}
    for a in range(eta+1):
        for b in range(eta+1):
            d[a-b]=d.get(a-b,0)+math.comb(eta,a)*math.comb(eta,b)
    t=sum(d.values()); return {x:c/t for x,c in d.items()}
def conv(a,b):
    o={}
    for x,p in a.items():
        for y,r in b.items(): o[x+y]=o.get(x+y,0)+p*r
    return o
def powc(a,n):
    out={0:1.0}; base=a
    while n:
        if n&1: out=conv(out,base)
        base=conv(base,base); n>>=1
        # prune
        out={x:p for x,p in out.items() if p>1e-320}; base={x:p for x,p in base.items() if p>1e-320}
    return out
def comp_err(d):
    o={}
    for x in range(q):
        c=((x<<d)+q//2)//q % (1<<d); y=(c*q+(1<<(d-1)))>>d
        e=(y-x)%q; e=e-q if e>q//2 else e
        o[e]=o.get(e,0)+1/q
    return o
def prod(a,b):
    o={}
    for x,p in a.items():
        for y,r in b.items(): o[x*y]=o.get(x*y,0)+p*r
    return o
def tail(D,t): return sum(p for x,p in D.items() if abs(x)>=t)
def noise(kk,eta1,eta2,du,dv,sum_parties=1):
    s=cbd(eta1)
    for _ in range(sum_parties-1): s=conv(s,cbd(eta1))   # s,e = sum of each party's own CBD sample
    e=s; r=cbd(eta1); e1=conv(cbd(eta2),comp_err(du)); e2=cbd(eta2)
    term=conv(prod(e,r),prod(s,e1))                 # e*r + s*(e1+cu)
    D=powc(term,kk*256)
    D=conv(D,conv(e2,comp_err(dv)))
    return D
for name,(kk,e1,e2,du,dv) in {"ML-KEM-768":(3,2,2,10,4),"ML-KEM-1024":(4,2,2,11,5)}.items():
    for parties in (1,2):
        D=noise(kk,e1,e2,du,dv,parties)
        base=tail(D,q/4)*256
        line=f"{name} keyshares={'standard' if parties==1 else 'sum of 2 CBD'}: spec decode fail log2={math.log2(base):7.1f}"
        for k in (3,4,5,6,7,8):
            f=tail(D,q/4-res[k][1])*256
            line+=f" | k={k}:{math.log2(f):7.1f}"
        print(line)
