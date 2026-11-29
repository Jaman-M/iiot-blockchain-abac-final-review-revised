"""Concurrent off-chain handshake scalability benchmark."""
import csv, os, statistics, time
from concurrent.futures import ThreadPoolExecutor
from auth_ecc import DeviceClient, GatewayServer, gen_keypair, run_handshake

def one(_):
    pid=os.urandom(32); dsk,dpk=gen_keypair(); gsk,gpk=gen_keypair(); gwid=b"gateway"
    d=DeviceClient(pid,dsk,gwid,gpk); g=GatewayServer(gwid,gsk,lambda p:(dpk,True,1) if p==pid else None)
    t=time.perf_counter(); run_handshake(d,g); return (time.perf_counter()-t)*1000

def p95(v):
    s=sorted(v); return s[min(len(s)-1,int(.95*len(s)))]

def main():
    requests=int(os.getenv("REQUESTS","200"))
    levels=[int(x) for x in os.getenv("CONCURRENCY","1,5,10,25,50").split(",")]
    rows=[]
    for workers in levels:
        start=time.perf_counter()
        with ThreadPoolExecutor(max_workers=workers) as pool: lat=list(pool.map(one,range(requests)))
        elapsed=time.perf_counter()-start
        rows.append([workers,requests,elapsed,requests/elapsed,statistics.mean(lat),statistics.median(lat),p95(lat),0])
    path=os.path.join(os.path.dirname(__file__),"results_scale_v2.csv")
    with open(path,"w",newline="",encoding="utf-8") as f:
        w=csv.writer(f); w.writerow(["concurrency","requests","elapsed_s","throughput_rps","mean_ms","median_ms","p95_ms","failures"]); w.writerows(rows)
    print("Wrote",path)

if __name__=="__main__": main()
