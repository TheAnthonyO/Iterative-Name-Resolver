from dnslib import DNSRecord, DNSHeader, DNSBuffer, DNSQuestion, RR, QTYPE, RCODE
from socket import socket, SOCK_DGRAM, AF_INET
from socket import timeout as SocketTimeout

DNS_PORT = 53
ROOT_SERVER = "199.7.83.42" 
ROOT_SERVERS = [
    "198.41.0.4",   
    "170.247.170.2", 
    "192.33.4.12",    
    "199.7.91.13",    
    "192.203.230.10", 
    "192.5.5.241",    
    "192.112.36.4",   
    "198.97.190.53",  
    "192.36.148.17",  
    "192.58.128.30",  
    "193.0.14.129",   
    "199.7.83.42",    
    "202.12.27.33",   
]

CACHE = {
    "A": {},       # hostname -> [ipv4,...]
    "CNAME": {},   # alias -> target
    "NS": {},      # zone -> [(ns_name, ip), ...]
}
CACHE_INDEX = []   # last .list numbering

def cache_list():
    global CACHE_INDEX
    CACHE_INDEX = []
    n = 1

    print("== Cache Entries ==")

    for host in CACHE["A"]:
        ips = CACHE["A"][host]
        print(f"{n}. [A] {host} -> {', '.join(ips)}")
        CACHE_INDEX.append(("A", host, None))
        n = n + 1

    for zone in CACHE["NS"]:
        pairs = CACHE["NS"][zone]
        i = 0
        while i < len(pairs):
            ns, ip = pairs[i]
            print(f"{n}. [NS] {zone} -> {ns} {ip}")
            CACHE_INDEX.append(("NS", zone, i))
            n = n + 1
            i = i + 1

    for alias in CACHE["CNAME"]:
        print(f"{n}. [CNAME] {alias} -> {CACHE['CNAME'][alias]}")
        CACHE_INDEX.append(("CNAME", alias, None))
        n = n + 1

    if len(CACHE_INDEX) == 0:
        print("(cache is empty)")

def cache_clear():
    CACHE["A"].clear()
    CACHE["CNAME"].clear()
    CACHE["NS"].clear()
    global CACHE_INDEX
    CACHE_INDEX = []
    print("All caches cleared.")

def cache_remove(idx_str: str):
    if idx_str.isdigit() is False:
        print("ERROR: .remove requires a positive integer from .list")
        return

    n = int(idx_str)
    if n <= 0:
        print("ERROR: index must be >= 1")
        return
    if n > len(CACHE_INDEX):
        print("ERROR: index out of range")
        return

    typ, key, subidx = CACHE_INDEX[n - 1]

    if typ == "A":
        if key in CACHE["A"]:
            del CACHE["A"][key]
            print(f"Removed [A] {key}")
        else:
            print("Nothing to remove")

    elif typ == "CNAME":
        if key in CACHE["CNAME"]:
            del CACHE["CNAME"][key]
            print(f"Removed [CNAME] {key}")
        else:
            print("Nothing to remove")

    elif typ == "NS":
        if key in CACHE["NS"]:
            lst = CACHE["NS"][key]
            if subidx is not None and 0 <= subidx < len(lst):
                ns, ip = lst.pop(subidx)
                print(f"Removed [NS] {key} -> {ns} {ip}")
                if len(lst) == 0:
                    del CACHE["NS"][key]
            else:
                print("Nothing to remove (index mismatch)")
        else:
            print("Nothing to remove")
    else:
        print("Unknown cache type")

    print("Tip: run .list again to refresh the numbering")

def get_dns_record(udp_socket, domain: str, parent_server: str, record_type: str, trace: bool = False):
    qrec = DNSRecord.question(domain, qtype=record_type)
    qrec.header.rd = 0

    udp_socket.sendto(qrec.pack(), (parent_server, DNS_PORT))
    pkt, _ = udp_socket.recvfrom(8192)
    buff = DNSBuffer(pkt)

    header = DNSHeader.parse(buff)

    if trace:
        print("DNS query", repr(qrec.header))
        print(repr(DNSQuestion(domain, qtype=record_type)))
        print("DNS header", repr(header))

    if qrec.header.id != header.id:
        if trace:
            print("Unmatched transaction")
        return None

    questions = []
    answers = []
    authority = []
    additional = []

    k = 0
    while k < header.q:
        q2 = DNSQuestion.parse(buff)
        questions.append(q2)
        if trace:
            print(f"Question-{k} {repr(q2)}")
        k = k + 1

    k = 0
    while k < header.a:
        a = RR.parse(buff)
        answers.append(a)
        if trace:
            print(f"Answer-{k} {repr(a)}")
        k = k + 1

    k = 0
    while k < header.auth:
        auth = RR.parse(buff)
        authority.append(auth)
        if trace:
            print(f"Authority-{k} {repr(auth)}")
        k = k + 1

    k = 0
    while k < header.ar:
        adr = RR.parse(buff)
        additional.append(adr)
        if trace:
            print(f"Additional-{k} {repr(adr)} Name: {adr.rname}")
        k = k + 1

    return header, questions, answers, authority, additional

def get_tld(name: str):
    parts = name.rstrip('.').split('.')
    i = len(parts) - 1
    while i >= 0:
        if parts[i] != "":
            return parts[i].lower()
        i = i - 1
    return ""

def extract_ns(authority_records):
    out = []
    i = 0
    while i < len(authority_records):
        rr = authority_records[i]
        if rr.rtype == QTYPE.NS:
            out.append(str(rr.rdata))
        i = i + 1
    return out

def extract_glue_ips(additional_records, ns_hostnames):
    want = set([h.rstrip('.').lower() for h in ns_hostnames])
    glue = {}
    i = 0
    while i < len(additional_records):
        rr = additional_records[i]
        if rr.rtype == QTYPE.A or rr.rtype == QTYPE.AAAA:
            name = str(rr.rname).rstrip('.').lower()
            if name in want:
                glue.setdefault(name, []).append(str(rr.rdata))
        i = i + 1
    return glue

# -------- Main resolver -------- !!! (most complex function) !!!
def resolve_name(sock, fqdn: str):
    key = fqdn.rstrip('.').lower()
    if key in CACHE["A"]:
        return CACHE["A"][key], "cache"

    target = key
    tld = get_tld(target)
    MAX_HOPS = 30
    hops = 0

    # start at root
    root_index = 0
    i = 0
    while i < len(ROOT_SERVERS):
        if ROOT_SERVERS[i] == ROOT_SERVER:
            root_index = i
            break
        i = i + 1
    current_server = ROOT_SERVERS[root_index]

    ns_candidates = []
    ns_index = -1

    # check cache for TLD NS
    if tld in CACHE["NS"]:
        pairs = CACHE["NS"][tld]
        j = 0
        while j < len(pairs):
            name, ip = pairs[j]
            if ":" not in ip:
                ns_candidates.append((name, ip))
            j = j + 1
        if len(ns_candidates) > 0:
            ns_index = 0
            current_server = ns_candidates[0][1]

    while hops < MAX_HOPS:
        hops = hops + 1

        try:
            res = get_dns_record(sock, target, current_server, "A")  # silent
        except SocketTimeout:
            if ns_index + 1 < len(ns_candidates):
                ns_index = ns_index + 1
                current_server = ns_candidates[ns_index][1]
                continue
            root_index = (root_index + 1) % len(ROOT_SERVERS)
            current_server = ROOT_SERVERS[root_index]
            ns_candidates = []
            ns_index = -1
            continue

        if res is None:
            root_index = (root_index + 1) % len(ROOT_SERVERS)
            current_server = ROOT_SERVERS[root_index]
            ns_candidates = []
            ns_index = -1
            continue

        header, questions, answers, authority, additional = res

        if header.rcode == RCODE.NXDOMAIN:
            print(f"ERROR: {target} does not exist (NXDOMAIN)")
            return [], "nxdomain"

        result_ips = []
        i = 0
        while i < len(answers):
            rr = answers[i]
            if rr.rtype == QTYPE.A:
                result_ips.append(str(rr.rdata))
            i = i + 1
        if len(result_ips) > 0:
            CACHE["A"][target] = result_ips
            return result_ips, "authoritative"

        cname = None
        i = 0
        while i < len(answers):
            rr = answers[i]
            if rr.rtype == QTYPE.CNAME:
                cname = str(rr.rdata.label).rstrip('.').lower()
                break
            i = i + 1

        if cname is not None:
            CACHE["CNAME"][target] = cname
            seen = set([target])
            nxt = cname
            loop = False
            while True:
                if nxt in seen:
                    loop = True
                    break
                seen.add(nxt)
                if nxt in CACHE["CNAME"]:
                    nxt = CACHE["CNAME"][nxt]
                    continue
                break
            if loop is True:
                print(f"ERROR: CNAME loop detected in chain: {', '.join(seen)}")
                return [], "unresolved"

            target = nxt
            tld = get_tld(target)
            if target in CACHE["A"]:
                return CACHE["A"][target], "alias+cache"
            hops = hops - 1
            ns_candidates = []
            ns_index = -1
            continue

        ns_names = extract_ns(authority)
        glue_map = extract_glue_ips(additional, ns_names)

        zone = None
        if len(authority) > 0:
            zone = str(authority[0].rname).rstrip('.').lower()

        ns_candidates = []
        ns_index = -1

        i = 0
        while i < len(ns_names):
            ns_full = ns_names[i]
            keyn = ns_full.rstrip('.').lower()
            if keyn in glue_map:
                addrs = glue_map[keyn]
                j = 0
                while j < len(addrs):
                    ip = addrs[j]
                    if ":" not in ip:
                        ns_candidates.append((ns_full, ip))
                        if zone is not None:
                            CACHE.setdefault("NS", {})
                            CACHE["NS"].setdefault(zone, [])
                            CACHE["NS"][zone].append((ns_full, ip))
                    j = j + 1
            i = i + 1

        if len(ns_candidates) == 0:
            k = 0
            while k < len(ns_names):
                ns_host_full = ns_names[k]
                ns_host = ns_host_full.rstrip('.').lower()
                try:
                    ns_ips, _src = resolve_name(sock, ns_host)
                except SocketTimeout:
                    ns_ips = []
                m = 0
                while m < len(ns_ips):
                    ip = ns_ips[m]
                    if ":" not in ip:
                        ns_candidates.append((ns_host_full, ip))
                        if zone is not None:
                            CACHE.setdefault("NS", {})
                            CACHE["NS"].setdefault(zone, [])
                            CACHE["NS"][zone].append((ns_host_full, ip))
                    m = m + 1
                k = k + 1

        if len(ns_candidates) == 0:
            root_index = (root_index + 1) % len(ROOT_SERVERS)
            current_server = ROOT_SERVERS[root_index]
            continue

        ns_index = 0
        current_server = ns_candidates[0][1]

    return [], "unresolved"

if __name__ == '__main__':
    sock = socket(AF_INET, SOCK_DGRAM)
    sock.settimeout(2)

    try:
        while True:
            user_input = input("Enter a domain name or .exit > ").strip()
            if user_input == ".exit":
                break
            if user_input == "":
                continue

            if user_input == ".list":
                cache_list()
                continue

            if user_input == ".clear":
                cache_clear()
                continue

            if user_input.startswith(".remove"):
                parts = user_input.split()
                if len(parts) != 2:
                    print("Usage: .remove N")
                    continue
                cache_remove(parts[1])
                continue

            if "." not in user_input:
                i = 0
                ok = False
                while i < len(ROOT_SERVERS):
                    server = ROOT_SERVERS[i]
                    try:
                        get_dns_record(sock, user_input, server, "NS", trace=True)
                        ok = True
                        break
                    except SocketTimeout:
                        i = i + 1
                        continue
                if ok is False:
                    print(f"ERROR: could not contact any root server for NS({user_input})")
                continue

            ips, src = resolve_name(sock, user_input)
            if len(ips) > 0:
                tag = "[cache]" if src in ("cache", "alias+cache") else "[authoritative]"
                print(f"{user_input} -> {', '.join(ips)} {tag}")
            else:
                print(f"Could not resolve {user_input}")
    finally:
        sock.close()
