"""Execute emitted ARM64 against independent Network/Blocks ABI models.

These are not real TLS sessions. The native acceptance script separately
checks Apple's actual TLS, trust, loader and callback implementations.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from mlc.compiler import compile_to_exe
from macos_emulator import NativeCallback, run_macho

SYSTEM = "/usr/lib/libSystem.B.dylib"
NETWORK = "/System/Library/Frameworks/Network.framework/Network"
SECURITY = "/System/Library/Frameworks/Security.framework/Security"
FOUNDATION = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"


class NetworkModel:
    """Apple C declarations, block layout and explicit reference ownership.

    No MiniLang implementation offsets are read except the public Block ABI.
    Block copies and disposals invoke actual generated C callbacks. All
    asynchronous callbacks execute on a foreign-thread callback context.
    """

    def __init__(self, case="success"):
        self.case = case
        self.machine = None
        self.next = 0x780000000
        self.blocks = {}
        self.objects = {}
        self.sent = []
        self.minimums = []
        self.server_names = []
        self.cancellations = 0
        self.copy_calls = 0
        self.dispose_calls = 0
        self.verifications = []
        self.receives = 0
        self.pending = []
        self.raced_listener = None
        self.chain_checks = 0

    def attach(self, machine):
        if self.machine is None:
            self.machine = machine
            machine.mem_map(self.next, 0x400000)

    def allocate(self, size=64):
        address = self.next
        self.next += (size + 15) & ~15
        self.machine.mem_write(address, b"\0" * size)
        return address

    def read64(self, address):
        return struct.unpack("<Q", self.machine.mem_read(address, 8))[0]

    def text(self, address):
        result = bytearray()
        while True:
            byte = bytes(self.machine.mem_read(address + len(result), 1))
            if byte == b"\0":
                return result.decode()
            result += byte

    def object(self, kind, **fields):
        value = self.allocate()
        self.objects[value] = {"kind": kind, "refs": 1, "children": [], "blocks": {}, **fields}
        return value

    def retain(self, value):
        assert value in self.objects and self.objects[value]["refs"] > 0
        self.objects[value]["refs"] += 1
        return value

    def collect_release(self, value, block_releases):
        item = self.objects[value]
        assert item["refs"] > 0, ("double release", value, item)
        item["refs"] -= 1
        if item["refs"] == 0:
            block_releases.extend(block for block in item["blocks"].values() if block)
            item["blocks"] = {}
            for child in item["children"]:
                self.collect_release(child, block_releases)

    def release(self, value):
        disposals = []
        self.collect_release(value, disposals)
        return self.release_blocks(disposals)

    def release_blocks(self, values, result=0):
        if not values:
            return result
        block, *rest = values
        item = self.blocks[block]
        assert item["refs"] > 0
        item["refs"] -= 1
        if item["refs"]:
            return self.release_blocks(rest, result)
        descriptor = self.read64(block + 24)
        self.dispose_calls += 1
        return NativeCallback(self.read64(descriptor + 24), (block,),
                              continuation=lambda _i, _f: self.release_blocks(rest, result))

    def copy_block(self, machine, args):
        self.attach(machine)
        source = args[0]
        if source in self.blocks:
            assert self.blocks[source]["refs"] > 0
            self.blocks[source]["refs"] += 1
            return source
        flags = struct.unpack("<I", machine.mem_read(source + 8, 4))[0]
        assert flags & (1 << 25) and flags & (1 << 30)
        descriptor = self.read64(source + 24)
        size = self.read64(descriptor + 8)
        assert size >= 32 and size <= 256
        assert self.text(self.read64(descriptor + 32)).startswith("v")
        destination = self.allocate(size)
        machine.mem_write(destination, bytes(machine.mem_read(source, size)))
        self.blocks[destination] = {"refs": 1}
        self.copy_calls += 1
        return NativeCallback(self.read64(descriptor + 16), (destination, source),
                              continuation=lambda _i, _f: destination)

    def install(self, value, key, block):
        old = self.objects[value]["blocks"].get(key, 0)
        if block:
            assert self.blocks[block]["refs"] > 0
            self.blocks[block]["refs"] += 1
        self.objects[value]["blocks"][key] = block
        return self.release_blocks([old] if old else [])

    def invoke(self, block, args=(), continuation=None, foreign=True):
        assert self.blocks[block]["refs"] > 0, ("invoking released block", block)
        return NativeCallback(self.read64(block + 16), (block, *args),
                              continuation=continuation or (lambda _i, _f: 0), foreign=foreign)

    def create_parameters(self, machine, args):
        self.attach(machine)
        options = self.object("security-options")
        protocol = self.object("tls-protocol", children=[options], options=options)
        tcp = self.object("tcp-protocol")
        parameters = self.object("parameters", children=[protocol, tcp], options=options)
        return self.invoke(args[0], (protocol,), foreign=False,
            continuation=lambda _i, _f: self.invoke(args[1], (tcp,), foreign=False,
                                                   continuation=lambda _i, _f: parameters))

    def connection(self, machine, args):
        parameters = self.objects[args[1]]
        self.retain(args[1])
        return self.object("connection", children=[args[1]], options=parameters["options"], cancelled=False)

    def listener(self, machine, args):
        self.retain(args[1])
        return self.object("listener", children=[args[1]], parameters=args[1],
                           options=self.objects[args[1]]["options"], cancelled=False)

    def listener_start(self, machine, args):
        listener = self.objects[args[0]]
        def ready(_i, _f):
            if self.case == "accept-timeout":
                return 0
            if self.case == "accept-race":
                self.raced_listener = args[0]
                return 0
            connection = self.connection(machine, [0, listener["parameters"]])
            callback = listener["blocks"]["incoming"]
            return self.invoke(callback, (connection,), continuation=lambda _i, _f: self.release(connection))
        return self.invoke(listener["blocks"]["state"], (2, 0), continuation=ready)

    def start(self, machine, args):
        connection = self.objects[args[0]]
        state = connection["blocks"]["state"]
        options = self.objects[connection["options"]]
        self.check_identity(options)
        if self.case == "connect-timeout":
            return 0
        if self.case == "trust-failure":
            error = self.object("error", code=48)
            return self.invoke(state, (4, error))
        verify = options["blocks"].get("verify", 0)
        if not verify:
            return self.invoke(state, (3, 0))
        # A real native block invoke function stores its bool result. This
        # exercises nativeCall on an address not obtained from nativeCallback.
        result = self.allocate(8)
        completion = self.allocate(40)
        invoke = self.allocate(16)
        machine.mem_write(invoke, struct.pack("<III", 0xF9401002, 0x39000041, 0xD65F03C0))
        machine.mem_write(completion + 16, struct.pack("<Q", invoke))
        machine.mem_write(completion + 32, struct.pack("<Q", result))
        def finish(_i, _f):
            accepted = bytes(machine.mem_read(result, 1)) == b"\1"
            self.verifications.append(accepted)
            return self.invoke(state, (3 if accepted else 4, 0))
        return self.invoke(verify, (0, 0, completion), continuation=finish)

    def cancel(self, machine, args):
        connection = self.objects[args[0]]
        connection["cancelled"] = True
        connection["cancel_count"] = connection.get("cancel_count", 0) + 1
        self.cancellations += 1
        if self.case in {"send-timeout", "receive-timeout"} and connection["cancel_count"] == 1:
            # Keep the asynchronous completion alive after the timed-out
            # operation returns and its managed caller runs a collection.
            # The second cancellation during close delivers it on a foreign
            # callback thread, after the operation's owner ref was released.
            return 0
        pending = [event for event in self.pending if event[0] == args[0]]
        self.pending = [event for event in self.pending if event[0] != args[0]]
        def next_event(index=0):
            if index == len(pending):
                return 0
            _, block, receive = pending[index]
            error = self.object("error", code=89)
            values = (0, 0, 0, error) if receive else (error,)
            return self.invoke(block, values, continuation=lambda _i, _f:
                self.release_blocks([block], next_event(index + 1)))
        return next_event()

    def send(self, machine, args):
        connection, data, context, complete, block = args[:5]
        self.check_identity(self.objects[self.objects[connection]["options"]])
        assert complete == 1
        payload = self.objects[data]["data"] if data else b""
        self.sent.append((payload, self.objects[context].get("final", False)))
        self.blocks[block]["refs"] += 1
        if self.case == "send-timeout":
            self.pending.append((connection, block, False))
            return 0
        return self.invoke(block, (0,), continuation=lambda _i, _f: self.release_blocks([block]))

    def receive(self, machine, args):
        connection, minimum, maximum, block = args[:4]
        assert minimum == 1 and maximum > 0
        self.blocks[block]["refs"] += 1
        if self.case == "receive-timeout":
            self.pending.append((connection, block, True))
            return 0
        if self.case == "receive-empty":
            return self.invoke(block, (0, 0, 0, 0), continuation=lambda _i, _f: self.release_blocks([block]))
        self.receives += 1
        payload = b"reply"[:maximum]
        data = self.object("data", data=payload)
        return self.invoke(block, (data, 0, 1, 0), continuation=lambda _i, _f:
            self.release_blocks([block], self.release(data)))

    def data_create(self, machine, args):
        assert args[2] == args[3] == 0, "default destructor must copy the source buffer"
        return self.object("data", data=bytes(machine.mem_read(args[0], args[1])))

    def data_map(self, machine, args):
        payload = self.objects[args[0]]["data"]
        raw = self.allocate(max(1, len(payload)))
        if payload:
            machine.mem_write(raw, payload)
        machine.mem_write(args[1], struct.pack("<Q", raw))
        machine.mem_write(args[2], struct.pack("<Q", len(payload)))
        return self.object("mapped-data")

    def semaphore_wait(self, machine, args):
        value = self.objects[args[0]]
        if value["count"]:
            value["count"] -= 1
            return 0
        if self.raced_listener:
            listener = self.objects[self.raced_listener]
            self.raced_listener = None
            connection = self.connection(machine, [0, listener["parameters"]])
            # The incoming callback runs after the wait has timed out, before
            # the caller acquires its queue mutex. Its token remains pending.
            return self.invoke(listener["blocks"]["incoming"], (connection,),
                               continuation=lambda _i, _f: self.release_blocks([], self.release(connection)) or 1)
        return 1

    def signal(self, machine, args):
        self.objects[args[0]]["count"] += 1
        return 0

    def initialized(self, function):
        def call(machine, args):
            self.attach(machine)
            return function(machine, args)
        return call

    def array_create(self, machine, args):
        _, values, count, callbacks = args[:4]
        entries = [self.read64(values + 8 * index) for index in range(count)]
        children = []
        if callbacks:
            # dlsym returns the ADDRESS of this exported struct. Accidentally
            # reading the first word (as for CF pointer constants) is invalid.
            assert bytes(machine.mem_read(callbacks, 4)) == bytes.fromhex("c0035fd6")
            children = [self.retain(value) for value in entries]
        return self.object("cf-array", entries=entries, children=children)

    def identity_create(self, machine, args):
        identity, chain = args[:2]
        # Apple's SecProtocolTypes.m retains the array, not each certificate.
        return self.object("sec-identity", children=[self.retain(identity), self.retain(chain)], chain=chain)

    def check_identity(self, options):
        identity = options.get("identity")
        if identity:
            self.chain_checks += 1
            item = self.objects[identity]
            assert item["refs"] > 0
            chain = self.objects[item["chain"]]
            assert chain["refs"] > 0 and chain["entries"]
            for certificate in chain["entries"]:
                assert self.objects[certificate]["refs"] > 0, "TLS used a released certificate after listener/import cleanup"

    def set_identity(self, machine, args):
        options, identity = args[:2]
        self.objects[options]["children"].append(self.retain(identity))
        self.objects[options]["identity"] = identity
        return 0

    def libraries(self):
        system = {
            "_NSConcreteStackBlock": lambda _m, _a: 0,
            "_Block_copy": self.copy_block,
            "_Block_release": lambda _m, a: self.release_blocks([a[0]]),
            "dispatch_queue_create": lambda _m, _a: self.object("queue"),
            "dispatch_semaphore_create": lambda _m, a: self.object("semaphore", count=a[0]),
            "dispatch_semaphore_signal": self.signal,
            "dispatch_semaphore_wait": self.semaphore_wait,
            "dispatch_time": lambda _m, a: a[1] + 1,
            "dispatch_retain": lambda _m, a: self.retain(a[0]),
            "dispatch_release": lambda _m, a: self.release(a[0]),
            "dispatch_data_create": self.data_create,
            "dispatch_data_create_map": self.data_map,
        }
        network = {
            "nw_retain": lambda _m, a: self.retain(a[0]),
            "nw_release": lambda _m, a: self.release(a[0]),
            "nw_parameters_create_secure_tcp": self.create_parameters,
            "nw_endpoint_create_host": lambda _m, a: self.object("endpoint", host=self.text(a[0]), port=self.text(a[1])),
            "nw_connection_create": self.connection,
            "nw_connection_set_queue": lambda _m, _a: 0,
            "nw_connection_set_state_changed_handler": lambda _m, a: self.install(a[0], "state", a[1]),
            "nw_connection_start": self.start,
            "nw_connection_cancel": self.cancel,
            "nw_connection_send": self.send,
            "nw_connection_receive": self.receive,
            "nw_content_context_create": lambda _m, _a: self.object("content-context"),
            "nw_content_context_set_is_final": lambda _m, a: self.objects[a[0]].update(final=bool(a[1])) or 0,
            "nw_tls_copy_sec_protocol_options": lambda _m, a: self.retain(self.objects[a[0]]["options"]),
            "nw_tcp_options_set_no_delay": lambda _m, a: 0 if a[1] == 1 else self.fail("no-delay"),
            "nw_error_get_error_code": lambda _m, a: self.objects[a[0]]["code"],
            "nw_listener_create_with_port": self.listener,
            "nw_listener_set_queue": lambda _m, _a: 0,
            "nw_listener_set_state_changed_handler": lambda _m, a: self.install(a[0], "state", a[1]),
            "nw_listener_set_new_connection_handler": lambda _m, a: self.install(a[0], "incoming", a[1]),
            "nw_listener_start": self.listener_start,
            "nw_listener_cancel": self.cancel,
            "nw_listener_get_port": lambda _m, _a: 43210,
        }
        security = {
            "sec_release": lambda _m, a: self.release(a[0]),
            "sec_protocol_options_set_min_tls_protocol_version": lambda _m, a: self.minimums.append(a[1]) or 0,
            "sec_protocol_options_set_tls_server_name": lambda _m, a: self.server_names.append(self.text(a[1])) or 0,
            "sec_protocol_options_set_peer_authentication_required": lambda _m, a: self.objects[a[0]].update(peer=bool(a[1])) or 0,
            "sec_protocol_options_set_verify_block": lambda _m, a: self.install(a[0], "verify", a[1]),
            "sec_protocol_options_set_local_identity": self.set_identity,
            "sec_identity_create_with_certificates": self.identity_create,
            "sec_trust_copy_ref": lambda _m, _a: self.object("trust"),
            "SecPolicyCreateSSL": lambda _m, _a: 0,
        }
        foundation = {
            "CFStringCreateWithCString": lambda _m, _a: self.object("cf-string"),
            "CFRelease": lambda _m, a: self.release(a[0]),
            "CFArrayCreate": self.array_create,
            "CFArrayGetCount": lambda _m, a: len(self.objects[a[0]]["entries"]),
            "CFArrayGetValueAtIndex": lambda _m, a: self.objects[a[0]]["entries"][a[1]],
            "kCFTypeArrayCallBacks": lambda _m, _a: 0,
        }
        system["probe_sec_identity"] = lambda _m, _a: self.object("cf-identity")
        system["probe_certificate"] = lambda _m, _a: self.object("cf-certificate")
        return {library: {name: self.initialized(function) for name, function in functions.items()}
                for library, functions in ((SYSTEM, system), (NETWORK, network), (SECURITY, security), (FOUNDATION, foundation))}


PROBE_SOURCE = r'''import std.tls as tls
import std.tls._macos_network as network
import std._macos_security as cf
extern function identity() from "/usr/lib/libSystem.B.dylib" symbol "probe_sec_identity" returns ptr
extern function certificate() from "/usr/lib/libSystem.B.dylib" symbol "probe_certificate" returns ptr
function listener()
  context = network._newContext(network.KIND_LISTENER, 1000)
  importedIdentity = identity()
  importedCertificate = certificate()
  imported = cf.array([importedIdentity, importedCertificate])
  nativePointerWrite(context + network.C_IDENTITY, network._networkIdentity(imported))
  cf.release(imported)
  cf.release(importedIdentity)
  cf.release(importedCertificate)
  cf.writeSize(context + network.C_MINIMUM, 0x0304)
  parameters = network._makeParameters(context)
  handle = network._listener("0", parameters)
  network._nwRelease(parameters)
  return tls.Listener(network._startListener(context, handle, 1000), false)
end function
function main(args)
  mode = args[0]
  if mode == "listener" or mode == "accept-timeout" or mode == "accept-race" then
    server = listener()
    if mode == "accept-timeout" then
      print typeof(try(server.accept(1))) == "error"
      print server.port()
      print server.close()
      return 0
    end if
    if mode == "accept-race" then
      print typeof(try(server.accept(1))) == "error"
      stream = server.accept(1000)
      print server.close()
      print stream.close()
      return 0
    end if
    print server.port()
    stream = server.accept(1000)
    print server.close()
    gc_collect()
    print stream.sendAll(bytes("hello"))
    print decode(stream.receive(128))
    print stream.close()
    return 0
  end if
  options = tls.clientOptions("localhost")
  if mode == "verify-override" then options.verifyPeer = false end if
  if mode == "verify-policy-failure" then options.caFile = "/model-ca.pem" end if
  stream = try(tls.dial("127.0.0.1", 443, options, 20))
  if mode == "connect-timeout" or mode == "trust-failure" or mode == "verify-policy-failure" then
    print typeof(stream) == "error"
    return 0
  end if
  if typeof(stream) == "error" then print stream.message; return 1 end if
  if mode == "verify-override" then print stream.close(); return 0 end if
  if mode == "send-timeout" or mode == "receive-timeout" or mode == "receive-empty" then
    result = void
    if mode == "send-timeout" then result = try(stream.sendAll(bytes("hello"))) else result = try(stream.receive(128)) end if
    print typeof(result) == "error"
    gc_collect()
    print stream.close()
    return 0
  end if
  gc_collect()
  print stream.sendAll(bytes("hello"))
  print decode(stream.receive(128))
  print len(stream.receive(128))
  print stream.shutdown()
  print stream.close()
  print stream.close()
  return 0
end function
'''


@unittest.skipUnless(importlib.util.find_spec("unicorn"), "requires test-only Unicorn")
class NetworkTLS13Tests(unittest.TestCase):
    _images = None

    @classmethod
    def setUpClass(cls):
        images = []
        with tempfile.TemporaryDirectory(prefix="minilang_network_") as temporary:
            path = Path(temporary) / "test.ml"
            path.write_text(PROBE_SOURCE)
            image = path.with_suffix(".macho")
            compile_to_exe(str(path), str(image), target="macos-arm64", include_dirs=[str(ROOT)],
                           heap_config={"reserve_bytes": 32*1024*1024, "commit_bytes": 65536,
                                        "grow_min_bytes": 16384, "gc_bytes_limit": 131072})
            images.append(("python", image.read_bytes()))
            compiler = os.environ.get("MINILANG_MACOS_ML_COMPILER")
            if compiler:
                result = subprocess.run([compiler, str(path), str(image), "--target", "macos-arm64", "-I", str(ROOT),
                                         "--heap-reserve", "32m", "--heap-commit", "64k", "--heap-grow", "16k", "--gc-limit", "128k"],
                                        capture_output=True, timeout=300)
                if result.returncode:
                    raise AssertionError((result.stdout + result.stderr).decode())
                images.append(("self-hosted", image.read_bytes()))
        cls._images = images

    def run_case(self, expected, case="success"):
        for compiler, image in self._images:
            with self.subTest(compiler=compiler, case=case):
                model = NetworkModel(case)
                result = run_macho(image, instruction_limit=50_000_000, native_libraries=model.libraries(),
                                   argv=("network-test", case))
                self.assertEqual(result, (expected, 0))
                self.assertEqual(model.copy_calls, model.dispose_calls)
                self.assertTrue(all(block["refs"] == 0 for block in model.blocks.values()))
                self.assertTrue(all(item["refs"] == 0 for item in model.objects.values() if item["kind"] != "error"),
                                [(item["kind"], item["refs"]) for item in model.objects.values() if item["refs"]])
                yield model

    def test_tls13_default_sni_send_receive_eof_and_block_lifetimes(self):
        for model in self.run_case(b"5\nreply\n0\ntrue\ntrue\ntrue\n"):
            self.assertEqual(model.minimums, [0x0304])
            self.assertEqual(model.server_names, ["localhost"])
            self.assertEqual(model.sent, [(b"hello", False), (b"", True)])
            self.assertEqual(model.receives, 1)

    def test_explicit_verification_override_invokes_apple_completion_block(self):
        for model in self.run_case(b"true\n", "verify-override"):
            self.assertEqual(model.verifications, [True])

    def test_connect_timeout_and_trust_failure_cleanup(self):
        for case in ("connect-timeout", "trust-failure"):
            for model in self.run_case(b"true\n", case):
                self.assertEqual(model.cancellations, 1)

    def test_verify_policy_error_completes_false_without_unhandled_callback_error(self):
        for model in self.run_case(b"true\n", "verify-policy-failure"):
            self.assertEqual(model.verifications, [False])
            self.assertEqual(model.cancellations, 1)

    def test_io_timeout_cancels_and_keeps_completion_context_alive(self):
        for case in ("send-timeout", "receive-timeout"):
            for model in self.run_case(b"true\ntrue\n", case):
                self.assertGreaterEqual(model.cancellations, 1)
                self.assertFalse(model.pending)

    def test_receive_without_data_or_eof_is_an_error_and_releases_resources(self):
        for model in self.run_case(b"true\ntrue\n", "receive-empty"):
            self.assertEqual(model.cancellations, 1)

    def test_listener_callback_queue_accept_and_independent_connection_ownership(self):
        for model in self.run_case(b"43210\ntrue\n5\nreply\ntrue\n", "listener"):
            self.assertEqual(model.minimums, [0x0304])
            self.assertEqual(model.sent, [(b"hello", False)])
            self.assertGreaterEqual(model.chain_checks, 2)
        for model in self.run_case(b"true\n43210\ntrue\n", "accept-timeout"):
            self.assertEqual(model.cancellations, 1)
        for model in self.run_case(b"true\ntrue\ntrue\n", "accept-race"):
            self.assertEqual(model.cancellations, 2)


if __name__ == "__main__":
    unittest.main()
