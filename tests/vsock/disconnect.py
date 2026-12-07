"""In the trusted Linux devkit only: close one echo stream, keep using the other."""
import socket
import struct


def connect():
    sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    sock.connect((socket.VMADDR_CID_HOST, 4040))
    return sock


ping = b'G3-CONTROL-PING'
frame = struct.pack('<I', len(ping)) + ping
with connect() as survivor, connect() as closing:
    closing.sendall(frame)
    closing.close()  # intentionally leave THIS echo reply unread, not the agent or the worker
    survivor.sendall(frame)
    survivor.shutdown(socket.SHUT_WR)
    received = bytearray()
    while len(received) < len(frame):
        chunk = survivor.recv(len(frame) - len(received))
        if not chunk:
            raise EOFError('premature EOF on surviving stream')
        received.extend(chunk)
    if received != frame:
        raise ValueError('wrong echo on surviving stream')
print('independent stream OK')
