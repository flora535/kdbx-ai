import hashlib
import hmac
import os
import secrets
import stat
import struct
import subprocess
import time
from pathlib import Path

from .protocol import Failure, receive, send


CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
SIGNATURE = '=anchor apple generic and identifier "com.google.Chrome" and certificate leaf[subject.OU] = "EQHXZ8M8AV"'


def pair_key(path):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
            info = os.fstat(stream.fileno())
            if info.st_uid != os.getuid() or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise OSError
            key = stream.read(33)
        if len(key) != 32:
            raise OSError
        return key
    except OSError:
        raise Failure("chrome_pairing_required") from None


def signed_chrome_parent(pid):
    try:
        result = subprocess.run(
            ["/bin/ps", "-p", str(pid), "-o", "ppid="],
            capture_output=True, check=True, timeout=2,
        )
        parent = int(result.stdout)
        result = subprocess.run(
            ["/bin/ps", "-p", str(parent), "-o", "comm="],
            capture_output=True, check=True, timeout=2,
        )
        if os.fsdecode(result.stdout).strip() != CHROME:
            return False
        signed = subprocess.run(
            ["/usr/bin/codesign", "--verify", "-R", SIGNATURE, CHROME],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4,
        )
        return signed.returncode == 0
    except (ValueError, OSError, subprocess.SubprocessError):
        return False


def proof(key, nonce):
    return hmac.new(key, b"kdbx-ai chrome bridge v1:" + nonce.encode("ascii"), hashlib.sha256).hexdigest()


def accept_bridge(listener, key):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        listener.settimeout(max(.1, deadline - time.monotonic()))
        client, _ = listener.accept()
        stream = None
        accepted = False
        try:
            pid, = struct.unpack("=i", client.getsockopt(0, 2, 4))  # macOS LOCAL_PEERPID
            if not signed_chrome_parent(pid):
                continue
            client.settimeout(3)
            stream = client.makefile("rwb")
            nonce = secrets.token_hex(32)
            send(stream, {"challenge": nonce})
            reply = receive(stream).get("proof")
            if isinstance(reply, str) and hmac.compare_digest(reply, proof(key, nonce)):
                send(stream, {"paired": True})
                ready = receive(stream)
                if (ready.get("op") != "ready" or ready.get("protocol") != 7
                        or not isinstance(ready.get("instance"), str) or not ready["instance"]
                        or not isinstance(ready.get("version"), str)):
                    raise Failure("chrome_bridge_unavailable")
                client.settimeout(60)
                accepted = True
                return client, stream
        except (OSError, ValueError, Failure):
            pass
        finally:
            if not accepted:
                if stream:
                    stream.close()
                client.close()
    raise Failure("chrome_bridge_unavailable")
