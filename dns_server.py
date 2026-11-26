import socket
import json 
import time
import argparse
from dns_codec import(
    parse_dns_query,
    build_dns_response,
    extract_min_ttl,
    rewrite_tx_id,
    QTYPE_A,
    QTYPE_TXT,
    QTYPE_NAMES,
)

UPSTREAM_DNS=("1.1.1.1",53)

def load_zones(filepath:str)->dict:
    with open(filepath,"r",encoding="utf-8")as f:
        return json.load(f)

def load_blocklist(filepath:str)->set:
    blocked=set()
    try:
        with open(filepath,"r",encoding="utf-8")as f:
            for line in f:
                clean=line.split("#",1)[0].strip().lower().rstrip(".")
                if clean:
                    blocked.add(clean)
    except FileNotFoundError:
        pass
    return blocked

def is_blocked(qname:str,blocklist:set)->bool:
    domain=qname.rstrip(".").lower()
    parts=domain.split(".")
    for i in range(len(parts)):
        candidate=".".join(parts[i:])
        if candidate in blocklist:
            return True
    return False

def forward_upstream(raw_query:bytes,upstream:tuple=UPSTREAM_DNS)->bytes:
    '''Forwards a raw DNS query to an upstream resolver over UDP.'''
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM)as up_sock:
        up_sock.settimeout(3.0)
        up_sock.sendto(raw_query,upstream)
        response,_=up_sock.recvfrom(4096)
        return response

def main():
    parser=argparse.ArgumentParser(description="Caching and sinkhole DNS server(RFC 1035)")
    parser.add_argument("--host",default="127.0.0.1",help="Bind IP")
    parser.add_argument("--port",type=int,default=5353,help="Bind UDP Port")
    parser.add_argument("--zones",default="zones.json",help="Local zones JSON file")
    parser.add_argument("--blocklist",default="blocklist.txt",help="Sinkhole blocklist file")
    args=parser.parse_args()

    zones=load_zones(args.zones)
    blocklist=load_blocklist(args.blocklist)

    #cache structure:{(qname,qtype):(raw_wire_bytes,expires_at_timestamp)}
    dns_cache={}
    stats={"blocked":0,"local":0,"cache_hit":0,"upstream":0}

    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind((args.host,args.port))
        print(f"[DNS] Listening on {args.host}:{args.port} | Upstream: {UPSTREAM_DNS[0]}:{UPSTREAM_DNS[1]}")
        print(f"[DNS] Zones:{len(zones.get('A',{}))} A-records | Blocklist: {len(blocklist)} domains\n")

        try:
            while True:
                raw_data,client_addr=sock.recvfrom(4096)
                t0=time.perf_counter()
                try:
                    query=parse_dns_query(raw_data)
                    qname=query["qname"]
                    qtype=query["qtype"]
                    qtype_str=QTYPE_NAMES.get(qtype,f"TYPE-{qtype}")

                    #1. SINKHOLE/BLOCKLIST CHECK
                    if is_blocked(qname,blocklist):
                        stats["blocked"]+=1
                        sink_records=[{"type":QTYPE_A,"ttl":60,"value":"0.0.0.0"}] if qtype==QTYPE_A else []
                        resp=build_dns_response(query,sink_records,rcode=0,authoritative=True)
                        sock.sendto(resp,client_addr)
                        ms=(time.perf_counter()-t0)*1000
                        print(f"[DNS] SINKHOLED | {qtype_str:<5} {qname}-> 0.0.0.0 ({ms:.2f}ms)")

                    #2. LOCAL AUTHORITATIVE ZONE CHECK
                    local_records=[]
                    if qtype==QTYPE_A and qname in zones.get("A",{}):
                        local_records.append({"type":QTYPE_A,"ttl":300,"value":zones["A"][qname]})
                    elif qtype==QTYPE_TXT and qname in zones.get("TXT",{}):
                        local_records.append({"type":QTYPE_TXT,"ttl":300,"value":zones["TXT"][qname]})

                    if local_records:
                        stats["local"]+=1
                        resp=build_dns_response(query,local_records,rcode=0,authoritative=True)
                        sock.sendto(resp,client_addr)
                        ms=(time.perf_counter()-t0)*1000
                        print(f"[DNS] LOCAL AUTH | {qtype_str:<5} {qname} -> {local_records[0]['value']} ({ms:.2f}ms)")
                        continue

                    #3.TTL CACHE CHECK
                    cache_key=(qname,qtype)
                    now=time.time()
                    if cache_key in dns_cache:
                        cached_wire,expires_at=dns_cache[cache_key]
                        if now <expires_at:
                            stats["cache_hit"]+=1
                            resp=rewrite_tx_id(cached_wire,query["tx_id"])
                            sock.sendto(resp,client_addr)
                            remaining=int(expires_at-now)
                            ms=(time.perf_counter()-t0)*1000
                            print(f"[DNS] CACHE HIT | {qtype_str:<5} {qname} (TTL left:{remaining}s | {ms:.2f}ms)")
                            continue
                        else:
                            del dns_cache[cache_key]

                    
                    #4. UPSTREAM RECURSIVE RESOLUTION & CACHE STORE
                    upstream_resp=forward_upstream(raw_data)
                    ttl=extract_min_ttl(upstream_resp)
                    if ttl>0:
                        dns_cache[cache_key]=(upstream_resp,now+ttl)

                    stats["upstream"]+=1
                    sock.sendto(upstream_resp,client_addr)
                    ms=(time.perf_counter()-t0)*1000
                    print(f"[DNS] -> UPSTREAM | {qtype_str:<5} {qname} (cached TTL={ttl}s) | {ms:.1f}ms")


                except socket.timeout:
                    print("[DNS] UPSTREAM DNS timed out.")
                except Exception as e:
                    print(f"[DNS] Malformed packet from {client_addr}:{e}")
        except KeyboardInterrupt:
            print(f"\n[DNS] Shutting down. Session Stats: {stats}")    

if __name__=="__main__":
    main()
