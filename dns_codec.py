'''Handles bit-level header unpacking ,label decoding,DNS name compression pointers, and resource record construction.'''

import socket
import struct

HEADER_FORMAT="!HHHHHH"
HEADER_SIZE=12

QTYPE_A=1
QTYPE_NS=2
QTYPE_CNAME=5
QTYPE_TXT=16
QTYPE_AAAA=28

QCLASS_IN=1

QTYPE_NAMES={
    QTYPE_A:"A",
    QTYPE_NS:"NS",
    QTYPE_CNAME:"CNAME",
    QTYPE_TXT:"TXT",
    QTYPE_AAAA:"AAAA",
}

def decode_qname(data:bytes,offset:int):
    '''Decodes length-prefixed DNS labels and returns (domain_str,next_offset). Supports RFC 1035 compression pointers.'''

    labels=[]
    jumped=False
    original_offset=offset
    max_jumps=10
    jumps=0

    while offset<len(data):
        length=data[offset]

        #Top 2 bits set indicates a 2-byte compression pointer
        if(length&0xC0)==0XC0:
            if not jumped:
                original_offset=offset+2
            pointer=struct.unpack("!H",data[offset:offset+2])[0]&0x3FFF
            offset=pointer
            jumped=True
            jumps+=1
            if jumps > max_jumps:
                raise ValueError("DNS compression pointer loop detected")
            continue
        offset+=1
        if length==0:
            break

        label=data[offset:offset+length].decode("ascii",errors="replace")
        labels.append(label)
        offset+=length

    final_offset=original_offset if jumped else offset
    return ".".join(labels).lower(),final_offset

def parse_dns_query(raw_packet:bytes):
    '''Unpacks the 12-byte DNS header and first question section.'''
    if len(raw_packet)<HEADER_SIZE:
        raise ValueError("Packet shorter than 12-byte DNS header")

    tx_id,flags,qdcount,ancount,nscount,arcount=struct.unpack(HEADER_FORMAT,raw_packet[:HEADER_SIZE])

    if qdcount<1:
        raise ValueError("DNS query has QDCOUNT=0")

    qname,offset=decode_qname(raw_packet,HEADER_SIZE)
    qtype,qclass=struct.unpack("!HH",raw_packet[offset:offset+4])
    question_end=offset+4
    raw_question=raw_packet[HEADER_SIZE:question_end]

    return{
        "tx_id":tx_id,
        "flags":flags,
        "qname":qname,
        "qtype":qtype,
        "qclass":qclass,
        "raw_question":raw_question,
    }

def build_dns_response(query:dict,records:list,rcode:int=0,authoritative:bool=True)->bytes:
    '''
    Constructs a complete binary DNS response packet.
    'records' is a list of dicts .
    '''
    #Flags bit layout
    rd=query["flags"]&0x0100
    aa=0x0400 if authoritative else 0x0000
    resp_flags=0x8000 | aa | rd | 0x0080 | (rcode & 0x000F)

    ancount=len(records)
    header=struct.pack(
        HEADER_FORMAT,
        query["tx_id"],
        resp_flags,
        1,# QDCOUNT=1
        ancount,#ANCOUNT
        0,#NSCOUNT
        0,#ARCOUNT
    )

    answer_bytes=bytearray()
    for rec in records:
        #0xC00C is a standard compression pointer pointing to offset 12 (the QNAME in question)
        answer_bytes+=struct.pack("!HH",0xC00C)
        rtype=rec["type"]
        ttl=rec.get("ttl",300)

        if rtype==QTYPE_A:
            rdata=socket.inet_aton(rec["value"])
        elif rtype==QTYPE_TXT:
            txt_bytes=rec["value"].encode("utf-8")[:255]
            rdata=struct.pack("!B",len(txt_bytes)) + txt_bytes
        else:
            continue

        answer_bytes+=struct.pack("!HHIH",rtype,QCLASS_IN,ttl,len(rdata))
        answer_bytes+=rdata

    return header+ query["raw_question"]+bytes(answer_bytes)

def extract_min_ttl(raw_response:bytes,default_ttl:int=60)->int:
    '''
    Parses the question and answer section of an upstream DNS response to find the lowest
    TTL across all returned Resource Records.
    '''
    if len(raw_response)<HEADER_SIZE:
        return default_ttl

    _,_,qdcount,ancount,_,_=struct.unpack(HEADER_FORMAT,raw_response[:HEADER_SIZE])
    if ancount==0:
        return default_ttl

    offset=HEADER_SIZE
    #skip question section(s)
    for _ in range(qdcount):
        _,offset=decode_qname(raw_response,offset)
        offset+=4 
    ttls=[]
    for _ in range(ancount):
        if offset>=len(raw_response):
            break
        _,offset=decode_qname(raw_response,offset)
        if offset+10>len(raw_response):
            break
        _,_,ttl,rdlength=struct.unpack("!HHIH",raw_response[offset:offset+10])
        ttls.append(ttl)
        offset+=10+rdlength
    return min(ttls) if ttls else default_ttl

def rewrite_tx_id(raw_response:bytes,new_tx_id:int)->bytes:
    return struct.pack("!H",new_tx_id) + raw_response[2:]