import json
import os
import stat
import struct
from pathlib import Path


MAX_MESSAGE = 128 * 1024


class Failure(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def encode(message):
    return json.dumps(message, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def decode(data):
    if len(data) > MAX_MESSAGE:
        raise Failure("invalid_message")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise Failure("invalid_message")
    return value


def send(stream, message):
    stream.write(encode(message) + b"\n")
    stream.flush()


def receive(stream):
    line = stream.readline(MAX_MESSAGE + 1)
    if not line.endswith(b"\n"):
        raise Failure("connection_closed")
    return decode(line)


def native_send(stream, message):
    payload = encode(message)
    stream.write(struct.pack("=I", len(payload)) + payload)
    stream.flush()


def native_receive(stream):
    header = stream.read(4)
    if len(header) != 4:
        raise Failure("connection_closed")
    size = struct.unpack("=I", header)[0]
    if not 0 < size <= MAX_MESSAGE:
        raise Failure("invalid_message")
    payload = stream.read(size)
    if len(payload) != size:
        raise Failure("connection_closed")
    return decode(payload)


def sockets():
    directory = Path("/tmp") / f"kdbx-ai-{os.getuid()}"
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Failure("unsafe_runtime_directory")
    return directory
