"""Load a local release with synthetic host callbacks. No network or live CPA needed."""
import base64
import ctypes as c
import json
import os
from pathlib import Path
import sys
import tempfile

pointer, size = c.c_void_p, c.c_size_t


class Buffer(c.Structure):
    _fields_ = [("ptr", pointer), ("length", size)]


Free = c.CFUNCTYPE(None, pointer, size)
HostCall = c.CFUNCTYPE(c.c_int, pointer, c.c_char_p, pointer, size, c.POINTER(Buffer))
Call = c.CFUNCTYPE(c.c_int, c.c_char_p, pointer, size, c.POINTER(Buffer))
Shutdown = c.CFUNCTYPE(None)


class Host(c.Structure):
    _fields_ = [("version", c.c_uint32), ("ctx", pointer), ("call", HostCall), ("free", Free)]


class Plugin(c.Structure):
    _fields_ = [("version", c.c_uint32), ("call", Call), ("free", Free), ("shutdown", Shutdown)]


memory = {}


@HostCall
def callback(ctx, name, ptr, length, out):
    if name == b"host.auth.list":
        result = {"files": [
            {"id": "one.json", "auth_index": "1", "type": "codex", "email": "user@example.org"},
            {"id": "two.json", "auth_index": "2", "type": "codex", "email": "two@example.org", "disabled": True},
        ]}
    elif name == b"host.auth.get":
        result = {"json": {"access_token": "private-test", "use_siwc": json.loads(c.string_at(ptr, length))["auth_index"] == "1",
                           "siwc": {"access_token": "private-test", "refresh_token": "private-test", "client_id": "test"}}}
    else:
        return 1
    raw = json.dumps({"ok": True, "result": result}).encode()
    buf = c.create_string_buffer(raw)
    memory[c.addressof(buf)] = buf
    out[0] = Buffer(c.addressof(buf), len(raw))
    return 0


@Free
def release(ptr, length):
    del memory[ptr]


def rpc(method, **args):
    data = json.dumps(args).encode()
    buf = Buffer()
    assert plugin.call(method.encode(), data, len(data), c.byref(buf)) == 0
    reply = json.loads(c.string_at(buf.ptr, buf.length))
    plugin.free(buf.ptr, buf.length)
    assert reply["ok"]
    return reply["result"]


def get(path):
    reply = rpc("management.handle", Method="GET", Path=path)
    assert reply["StatusCode"] == 200
    return base64.b64decode(reply["Body"])


with tempfile.TemporaryDirectory() as tmp:
    os.environ["BETTER_CPA_STATE_FILE"] = str(Path(tmp) / "state.json")
    os.environ["BETTER_CPA_MANAGEMENT_KEY"] = ""
    os.environ["BETTER_CPA_KEY_FILE"] = ""
    lib = c.CDLL(str(Path(sys.argv[1]).resolve()))
    host = Host(1, None, callback, release)
    plugin = Plugin()
    assert lib.cliproxy_plugin_init(c.byref(host), c.byref(plugin)) == 0
    assert plugin.version == 1
    meta = rpc("plugin.register")["metadata"]
    assert meta["Name"] == "better-cpa" and meta["GitHubRepository"]
    routes = rpc("management.register")
    assert len(routes["routes"]) == 10
    assert any(r["Path"].endswith("/automation") for r in routes["routes"])
    assert any(r["Path"].endswith("/status") for r in routes["routes"])
    assert any(r["Path"].endswith("/quota-query") for r in routes["routes"])
    html = get(routes["resources"][0]["Path"])
    state = get("/v0/management/plugins/better-cpa/state")
    assert b"private-test" not in state
    assert len(json.loads(state)["accounts"]) == 2
    assert b"function parseRows" in html and b"function refresh" in html
    assert not memory
    rpc("plugin.quiesce")
    plugin.shutdown()
    print("OK", meta["Version"], len(html), "UI bytes, C ABI, registration, state and shutdown")
    if len(sys.argv) == 3:
        # Self-contained, entirely synthetic UI fixture for a browser test.
        fixture = b'<script>window.fetch=async()=>({ok:true,json:async()=>(' + state + b')})</script>'
        Path(sys.argv[2]).write_bytes(html.replace(b"<body>", b"<body>" + fixture))
