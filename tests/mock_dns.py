import socket, sys

TXT_VALUE = sys.argv[1].encode() if len(sys.argv) > 1 else b"dummy"
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 53))
print(f"Mock DNS listening on 127.0.0.1:53, serving TXT: {TXT_VALUE.decode()}")

while True:
    data, addr = sock.recvfrom(512)
    # Собираем минимальный DNS-ответ с TXT-записью
    tx_id = data[:2]
    flags = b"\x81\x80"  # Standard query response, No error
    counts = b"\x00\x01\x00\x01\x00\x00\x00\x00"  # 1 question, 1 answer
    question = data[12:]
    txt_rdata = bytes([len(TXT_VALUE)]) + TXT_VALUE
    answer = (
        b"\xc0\x0c"          # Указатель на имя из вопроса
        b"\x00\x10"          # Type TXT (16)
        b"\x00\x01"          # Class IN (1)
        b"\x00\x00\x00\x3c"  # TTL 60s
        + len(txt_rdata).to_bytes(2, "big")
        + txt_rdata
    )
    sock.sendto(tx_id + flags + counts + question + answer, addr)
