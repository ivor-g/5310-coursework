"""Student starter code: implement an iterative DNS resolver."""
from __future__ import annotations

import argparse
from collections.abc import Generator
import random
import socket
import struct
import sys

from dns_model import DNSMessage, DNSQuestion, DNSRecord

QTYPE = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16}
IN = 1


class DNSError(RuntimeError):
    pass


def fqdn(name: str) -> str:
    return name.rstrip(".").lower() + "."


def encode_name(name: str) -> bytes:
    """Encode an uncompressed QNAME. Provided as a starting point."""
    labels = name.rstrip(".").split(".") # remove end . and split up into labelsc
    serialisation = bytearray()

    for label in labels:
        raw = label.encode("ascii")
        length = len(raw)

        if length > 63: # labels can't be over 63 bytes long
            raise DNSError(f"label too long: {label}")

        # add length of label and label to final name
        serialisation.append(length)
        serialisation += raw

    serialisation.append(0) # append trailing 0 to show where name ends

    return bytes(serialisation) # convert from bytearray to bytes

def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a QNAME from PACKET starting at OFFSET.

    Return the decoded name and the offset of the next byte after the name.
    """
    name = packet[offset:] # extract just the name from the packet

    if not name: # if offset == packet length no data will be in name
        raise DNSError("offset reached end of packet")

    if name[0] >> 6 == 0x3: # if first 2 bits are 11 then label is a pointer
        return resolve_name_compression(packet, offset), offset + 2

    length = int(name[0]) + 1 # + 1 because i want label + number to be included in the slice
    labels = []

    while length - 1 != 0: # end of name when length == 0
        if name[0] >> 6 == 0x3: # check for pointer
            name = resolve_name_compression(packet, offset)
            labels.append(name[:-1])  # -1 to get rid of extra . at end of name
            offset += 1
            break # there won't be any labels after a pointer
        label = name[1:length].decode("ascii")
        labels.append(label)
        name = name[length:]
        offset += length
        length = int(name[0]) + 1

    # add . between each label and trailing .
    domain = ".".join(labels)
    domain += "."

    return domain, offset + 1 # +1 because it wasn't iterated to account for the 0 at the end

def resolve_name_compression(packet: bytes, offset: int) -> str:
    """returns the labels from where the pointer points to in the packet"""
    name = packet[offset:]
    pointer = int.from_bytes(name[:2])&0x3fff # mask removes the first 2 11 bits

    if pointer >= offset: # make sure pointer isn't pointer somewhere further into the packet or the same name (infinite loop)
        raise DNSError("Pointer is pointing to same address or larger")
    
    name, _ = decode_name(packet, pointer) # get the name from the pointer
    return name

def make_query(msg: DNSMessage) -> bytes:
    """Build a standard UDP DNS query with recursion disabled."""
    # encode the message header data into bytes in format specified ! = network bit endian, H = unsigned short
    header = struct.pack("!HHHHHH", msg.ident & 0xFFFF, msg.flags & 0xFFFF,
                         len(msg.questions), 0, 0, 0)
    body = b""
    for question in msg.questions:
        qname = encode_name(question.name)
        body += qname + struct.pack("!HH", question.type, question.cls) # encode question into bytes from message data
    return header + body


def query_server(msg: DNSMessage, timeout: float, server: str) -> bytes:
    """Send one UDP query to SERVER and return the raw response bytes."""
    data = make_query(msg)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        response = get_response(sock, data, server)
        return response

def get_response(sock: socket, data: bytes, server: str) -> bytes:
    """retry mechanism for receiving the packet from the server"""
    for i in range(3):
        if sock.gettimeout() != 0:
            sock.sendto(data, (server, 53))
            response = None
            try:
                response, _ = sock.recvfrom(4096)
            except socket.timeout:
                print(f"timeout on try: {i}")
            if response: return response
    raise DNSError("server response not received after retries")

def query(server: str, name: str, qtype: int, timeout: float, ident: int = -1) -> DNSMessage:
    """Send ONE query for NAME and QTYPE to SERVER and return the parsed reply.

    Recursion desired is off. If IDENT is -1 a random identifier is used.
    """
    if ident == -1:
        ident = random.randrange(0, 65536)
    msg = DNSMessage(ident=ident, flags=0, questions=[
                     DNSQuestion(fqdn(name), qtype)])

    response = query_server(msg, timeout, server)
    reply = parse_response(response, msg.ident)
    if reply.ident != msg.ident:
        raise DNSError("unexpected DNS response ID")
    return reply


def parse_response(packet: bytes, expected_id: int) -> DNSMessage:
    """TODO: parse header, question, and all resource-record sections.

    Your parser must support compressed names (RFC 1035 section 4.1.4) in
    owner names and NS, CNAME, and MX RDATA. Return a useful representation
    containing answer, authority, and additional records. Use the supplied
    DNSMessage, DNSQuestion, and DNSRecord classes from dns_model.py.
    """
    header = packet[:12] # isolate the header from the rest of the packet for data extraction

    # get the header data into separate variables as ints in format specified
    response_id, flags, QDCount, ANCount, NSCount, ARCount = struct.unpack("!HHHHHH", header)
    
    # check for errors
    handle_flags(flags)

    # make sure ids match
    if response_id != expected_id:
        raise DNSError("Expected ID did not match response ID")

    questions = []
    offset = 12 # header is 12 bytes


    # get questions
    for i in range(QDCount):
        name, offset = decode_name(packet, offset)
        QType, QClass = struct.unpack("!HH", packet[offset : offset + 4]) # get question type and class from packet bytes
        question = DNSQuestion(name, QType, QClass) # put data into question object
        questions.append(question)
        offset += 4 # each question is 4 bytes

    # get the answers, authorites and additionals from the packet
    answers, offset = get_records(packet, ANCount, offset)
    authorities, offset = get_records(packet, NSCount, offset)
    additionals, offset = get_records(packet, ARCount, offset)

    # put packet into DNSMessage object
    msg = DNSMessage(response_id, flags, questions, answers, authorities, additionals)

    return msg

def handle_flags(flags: int):
    """check for errors reported in the packet headers flags"""
    rcode = flags&0x000f
    errors = {
        1: "format error: name server unable to interpret query",
        2: "server failure: name server unable to process query",
        3: "name error: queried name does not exist",
        4: "query type not implemented by name server",
        5: "operation refused due to policy reasons"
    }

    if rcode in errors:
        raise DNSError(errors[rcode])

    if rcode != 0:
        raise DNSError(f"DNS error: response code {rcode}")

def get_records(packet: bytes, count: int, offset: int) -> tuple[list, int]:
    """get resource records from the packet and return them as a list and the new offset"""
    items = []

    for i in range(count):
        name, offset = decode_name(packet, offset)
        AType, AClass, ttl, RDLength = struct.unpack("!HHLH", packet[offset : offset + 10]) # resource record data from bytes to ints
        offset += 10
        data = packet[offset : offset + RDLength] # isolate the RR data from the packet

        # format the data according to the record type
        if AType == QTYPE["NS"] or AType == QTYPE["CNAME"]:
            RData, _ = decode_name(packet, offset)
        elif AType == QTYPE["A"]:
            RData = socket.inet_ntoa(data)
        elif AType == QTYPE["MX"]:
            priority = int.from_bytes(data[:2])
            server, _ = decode_name(packet, offset + 2)
            RData = priority, server
        elif AType == QTYPE["TXT"]:
            data = data[1:] # first byte is length data that my implementation doesn't need
            RData = data.decode("ascii")
        else:
            RData = data # if the type is unknown, return the data unmodified 

        # make DNSRecord object from data
        item = DNSRecord(name, AType, RData, AClass, ttl)
        items.append(item)
        offset += + RDLength

    return items, offset

def resolve_iteratively(name: str, qtype: int, root: str, timeout: float = 2.0,
                        trace: bool = False) -> list[DNSRecord]:
    """TODO: resolve NAME iteratively, starting at the ROOT server.

    Follow referrals using glue A records. Handle timeouts and NXDOMAIN/NODATA responses. Return the list of final answer DNSRecord objects.
    With TRACE, print each query and referral step.
    """
    responses = []

    # if trace, print what is being queried
    if trace:
        print(f"querying: server: {root}, name: {name}, type: {qtype}") 

    # get response from the server
    response = query(root, name, qtype, timeout)
    responses.append(response)

    # if no answer, query the next server
    while not responses[len(responses) - 1].answers:
        # if there are no ns records in the response then it is an empty answer
        ns = []
        for record in response.authority:
            if record.type == QTYPE["NS"]:
                ns.append(record)
                break;
        if not ns:
            return []

        referral = get_ip(response) # get ip of next server
        ip = referral.value
        rname = referral.name
        # if trace, print the referral data
        if trace:
            print(f"referred to: server: {ip}, name: {rname}") 
        # if trace, print what is being queried
        if trace:
            print(f"querying: server: {ip}, name: {name}, type: {qtype}") 

        # query next server
        response = query(ip, name, qtype, timeout)
        if not response:
            raise DNSError("no response from server")
        responses.append(response)

    answer = response.answers
    return answer

def get_ip(msg: DNSMessage) -> DNSRecord:
    """
    gets next server ip from the response and check that it is a valid ip 
    and matches the nameserver reported in the authority section
    """
    ns = []

    # get nameserver to test against additional section ip name
    for record in msg.authority:
        if record.type == QTYPE["NS"]:
            ns.append(record)

    # if no nameserver referral returned
    if not ns:
        raise DNSError("no referral nameserver found")

    nameserver = ns[0].value

    A = []

    # get the ip address from the additional section if it matches the correct nameserver
    for record in msg.additional:
        if record.type == QTYPE["A"]:
            A.append(record)

    # if there are no ip addresses found
    if not A:
        raise DNSError("no glue found for referral")

    valid_referrals = []

    # see if any nameservers match with an ip
    for nameserver in ns:
        for referral in A:
            if fqdn(nameserver.value) == fqdn(referral.name):
                valid_referrals.append(referral)
    
    # if no matches are found
    if not valid_referrals:
        raise DNSError("no nameservers match an ip")

    final_referral = None

    for referral in valid_referrals:
        # check that it is a valid ip address
        try:
            socket.inet_aton(referral.value)
            final_referral = referral
            break;
        except socket.error:
            print(f"referral for {referral.name} has invalid ip: {referral.value}")

    # if there are no valid ip addresses then raise error
    if not final_referral:
        raise DNSError("no valid glue found")

    return final_referral

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("type", choices=QTYPE)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--server", metavar="ADDRESS",
                        help="send one query to this server")
    target.add_argument("--root", metavar="ADDRESS",
                        help="resolve iteratively, starting at this root server")
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--trace", action="store_true",
                        help="print each resolution step (only with --root)")
    args = parser.parse_args()

    try:
        if args.server:
            response = query(args.server, args.name,
                             QTYPE[args.type], args.timeout)
            print(str(response))
        else:
            records = resolve_iteratively(
                args.name, QTYPE[args.type], args.root, args.timeout, args.trace)
            answer = DNSMessage(0, 0x8000, [DNSQuestion(fqdn(args.name), QTYPE[args.type])],
                                answers=records)
            print(str(answer))

    except DNSError as e:
        print(f"DNS error: {e}")
        return 1
    except socket.timeout:
        print("Query timed out")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
