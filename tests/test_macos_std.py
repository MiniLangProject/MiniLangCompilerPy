"""Darwin std source/ABI contracts and executable portable-path regressions.

The host execution tests preprocess std for macOS first, then compile those exact
portable paths to Linux for execution. They do not claim to exercise Darwin OS
calls. Real libSystem/framework integration still requires a native Mac run.
"""
from __future__ import annotations

import base64
import importlib.util
import os
import platform
import struct
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from mlc import minilang_parser as parser

BASE_MODULES = (
    "platform.ml", "fs.ml", "_macos_fs.ml", "io/file.ml", "process.ml",
    "console.ml", "time.ml", "net.ml", "memory.ml", "math.ml",
    "threading.ml", "concurrent/shared_value.ml", "bytes.ml", "fmt.ml",
    "compress/rle.ml", "compress/lz4.ml", "encoding/base64.ml",
    "cli.ml", "compress/deflate.ml", "compress/gzip.ml", "compress/zip.ml",
    "compress/zlib.ml", "encoding/csv.ml", "encoding/toml.ml",
    "encoding/utf8.ml", "io/buffered.ml", "io/temp.ml", "log.ml",
    "math/bigint.ml", "math/matrix.ml", "math/vector.ml", "math/_linear.ml",
    "net/http.ml", "net/url.ml", "process/_child.ml", "time/rfc3339.ml",
)
FRAMEWORK_MODULES = (
    "_macos_security.ml", "crypto/_macos.ml", "tls/_macos.ml",
    "_macos_media.ml", "_macos_midi.ml", "crypto.ml", "crypto/aes_gcm.ml",
    "crypto/ecdsa_p256.ml", "tls.ml", "video.ml",
)
ALL_MODULES = BASE_MODULES + FRAMEWORK_MODULES


def selected(path: Path, target: str = "macos-arm64") -> str:
    parser.set_compile_target(target)
    return parser.preprocess_compile_directives(path.read_text(), str(path))


def parse_source(text: str, filename: str):
    return parser.Parser(parser.tokenize(text), text, filename).parse_program()


class DarwinStdSourceTests(unittest.TestCase):
    def tearDown(self):
        parser.set_compile_target("windows-x64")

    def test_base_modules_parse_for_every_target(self):
        for target in ("macos-arm64", "linux-x64", "windows-x64", "minux-x64"):
            for name in ALL_MODULES:
                if "_macos" in name and target != "macos-arm64":
                    continue
                with self.subTest(target=target, module=name):
                    parse_source(selected(ROOT / "std" / name, target), name)

    def test_darwin_base_does_not_import_foreign_platform_libraries(self):
        for name in ALL_MODULES:
            text = selected(ROOT / "std" / name)
            with self.subTest(module=name):
                self.assertNotRegex(text, r'from "(?:libc\.so|libm\.so|kernel32\.dll|ws2_32\.dll|msvcrt\.dll|libminilang_)')
                self.assertNotIn("asm unsafe x64", text)
        filesystem = selected(ROOT / "std/fs.ml")
        self.assertIn("import std._macos_fs", filesystem)
        self.assertNotIn("import std._linux_fs", filesystem)
        threading = selected(ROOT / "std/threading.ml")
        self.assertNotRegex(threading, r'symbol "(?:sem_init|sem_getvalue|pthread_condattr_setclock)"')
        self.assertIn('symbol "pthread_cond_timedwait_relative_np"', threading)
        process = selected(ROOT / "std/process.ml")
        self.assertNotIn('"/proc/self/exe"', process)
        self.assertIn('symbol "_NSGetExecutablePath"', process)

    def test_open_declares_apple_variadic_boundary(self):
        for name in ("_macos_fs.ml", "io/file.ml"):
            nodes = parse_source(selected(ROOT / "std" / name), name)
            matches = [node for node in nodes if isinstance(node, parser.ExternFunctionDef) and node.name == "_open"]
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0].variadic_fixed, 2)
            self.assertEqual(matches[0].dll, "/usr/lib/libSystem.B.dylib")

    def test_compiler_repositories_share_identical_std_providers(self):
        other = ROOT.parent / "MiniLangCompilerML-macos"
        if not other.is_dir():
            other = ROOT.parent / "MiniLangCompilerML"
        if not other.is_dir():
            self.skipTest("second compiler checkout not present")
        for name in ALL_MODULES:
            with self.subTest(module=name):
                self.assertEqual((ROOT / "std" / name).read_bytes(), (other / "std" / name).read_bytes())


    def test_securetransport_contract_and_apple_framework_dependencies(self):
        tls = selected(ROOT / "std/tls.ml")
        self.assertIn("import std.tls._macos", tls)
        self.assertIn('ClientOptions(serverName, true, void, "1.3", void)', tls)
        provider = selected(ROOT / "std/tls/_macos.ml")
        self.assertIn('version == "1.2"', provider)
        self.assertIn('nativeCallback(_socketRead, "c:ptr,ptr,ptr->i32")', provider)
        self.assertIn('nativeCallback(_socketWrite, "c:ptr,ptr,ptr->i32")', provider)
        self.assertIn('symbol "SecTrustEvaluateWithError"', provider)
        self.assertIn('symbol "SecPolicyCreateSSL"', provider)
        self.assertIn('symbol "SSLSetPeerDomainName"', provider)
        self.assertIn('kSecImportToMemoryOnly', provider)
        self.assertNotIn('symbol "SSLSetEnableCertVerify"', provider)
        self.assertNotIn('symbol "close"', provider)
        media = parse_source(selected(ROOT / "std/_macos_media.ml"), "media")
        sends = [node for node in media if isinstance(node, parser.ExternFunctionDef)
                 and node.symbol == "objc_msgSend"]
        self.assertGreaterEqual(len(sends), 8)
        self.assertTrue(all(node.variadic_fixed < 0 for node in sends))
        self.assertGreaterEqual(len({(len(node.params), node.ret_ty) for node in sends}), 5)

    def test_durable_flush_and_atomic_no_replace_use_darwin_contracts(self):
        source = selected(ROOT / "std/io/file.ml")
        self.assertIn('F_FULLFSYNC = 51', source)
        self.assertIn('symbol "fcntl" returns i32 variadic 2', source)
        self.assertIn('symbol "renamex_np"', source)
        self.assertIn('RENAME_EXCL = 4', source)
        source = selected(ROOT / "std/_macos_fs.ml")
        self.assertNotIn('delete(destinationPath)', source)
        self.assertIn('_renameExclusive(sourcePath, destinationPath, flags)', source)

class DarwinPortableExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not sys.platform.startswith("linux"):
            raise unittest.SkipTest("portable differential fixture executes a Linux host binary")
        cls.temporary = tempfile.TemporaryDirectory(prefix="minilang_darwin_std_")
        cls.directory = Path(cls.temporary.name)
        for source in (ROOT / "std").rglob("*.ml"):
            destination = cls.directory / "std" / source.relative_to(ROOT / "std")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(selected(source))
        parser.set_compile_target("windows-x64")
        source = cls.directory / "probe.ml"
        source.write_text('''import std.platform as platform
import std.net as net
import std._macos_fs as fs
import std.threading as threading
import std.time as time
import std.bytes as b
import std.fmt as fmt
import std.encoding.base64 as base64
import std.compress.rle as rle
import std.compress.lz4 as lz4
function main(args)
  print platform.operatingSystem()
  print platform.architecture()
  print platform.dynamicLibraryExtension()
  print platform.isMacOS()
  print platform.isLinux()
  print base64.toBase64(net._sockaddrIn(0x0100007f, 443))
  print fs.STAT_SIZE
  print fs.STAT_FILE_SIZE_OFFSET
  print fs.DIRENT_NAME_OFFSET
  print fs.O_CREAT
  print fs.O_EXCL
  print fs.O_TRUNC
  print fs.O_APPEND
  print net.SOL_SOCKET
  print net.SO_SNDTIMEO
  print net.SO_RCVTIMEO
  print time.linux.CLOCK_MONOTONIC
  print threading.PTHREAD_MUTEX_SIZE
  print threading.PTHREAD_MUTEXATTR_SIZE
  print threading.PTHREAD_COND_SIZE
  print threading.PTHREAD_CONDATTR_SIZE
  print threading.PTHREAD_MUTEX_RECURSIVE
  raw = bytes(16, 0)
  time.linux._putI64(raw, 0, -9876543210)
  print time.linux._i64le(raw, 0)
  threading._putTimespecField(raw, 8, 999000000)
  print time.linux._i64le(raw, 8)
  print b.ctEquals(bytes(3, 5), bytes(4, 5))
  left = bytes(37, 0x55)
  right = bytes(37, 0x0f)
  print b.ctEquals(b.xor(left, right), bytes(37, 0x5a))
  b.xorInPlace(left, right)
  print b.ctEquals(left, bytes(37, 0x5a))
  payload = bytes(5000, 0)
  for i = 0 to 4999
    payload[i] = ((i div 17) ^ (i % 7)) & 255
  end for
  print b.ctEquals(rle.decode(rle.encode(payload), len(payload)), payload)
  print b.ctEquals(lz4.decode(lz4.encode(payload), len(payload)), payload)
  print b.ctEquals(base64.fromBase64(base64.toBase64(payload)), payload)
  text = decode(bytes(300, 65)) + "\\n\\t\\\\\\\""
  print fmt.quote(text) == "\\\"" + decode(bytes(300, 65)) + "\\\\n\\\\t\\\\\\\\\\\\\\\"\\\""
  return 0
end function
''')
        binary = cls.directory / "probe"
        command = [sys.executable, str(ROOT / "mlc_win64.py"), str(source), str(binary), "--target", "linux-x64", "-I", str(cls.directory)]
        built = subprocess.run(command, cwd=cls.directory, capture_output=True, timeout=120)
        if built.returncode:
            raise AssertionError((built.stdout + built.stderr).decode(errors="replace"))
        binary.chmod(0o755)
        executed = subprocess.run([str(binary)], capture_output=True, timeout=30)
        if executed.returncode:
            raise AssertionError((executed.stdout + executed.stderr).decode(errors="replace"))
        cls.lines = executed.stdout.decode().splitlines()

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_platform_and_sockaddr_layout(self):
        # sockaddr_in: uint8 length, uint8 AF_INET, network-order port/address.
        expected_address = base64.b64encode(bytes([16, 2, 1, 187, 127, 0, 0, 1]) + bytes(8)).decode()
        self.assertEqual(self.lines[:6], ["macos", "arm64", ".dylib", "true", "false", expected_address])

    def test_darwin_native_record_and_constant_contracts(self):
        # Apple XNU stat.h/dirent.h/fcntl.h/socket.h, Libc _time.h, and
        # libpthread _pthread_types.h/pthread.h (LP64 signature + opaque bytes).
        self.assertEqual(list(map(int, self.lines[6:22])), [144, 96, 21, 512, 2048, 1024, 8, 65535, 4101, 4102, 6, 64, 16, 48, 16, 2])

    def test_portable_byte_paths_preserve_behavior(self):
        self.assertEqual(self.lines[22:], ["-9876543210", "999000000", "false", "true", "true", "true", "true", "true", "true"])


class DarwinCryptoConstructionTests(unittest.TestCase):
    """Execute RFC 7748 and compare the portable GCM construction with OpenSSL.

    Only the three AES-ECB primitive adapter functions are replaced in a
    temporary fixture. The committed Darwin GCM/CTR/GHASH implementation is
    executed unchanged; CommonCrypto ABI behavior still needs native macOS.
    """
    def test_x25519_vectors_and_gcm_interoperability(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("host fixture executes native Linux code")
        import ctypes.util
        import re
        if not ctypes.util.find_library("crypto"):
            self.skipTest("OpenSSL is required only as an independent test oracle")
        with tempfile.TemporaryDirectory(prefix="minilang_darwin_crypto_") as temporary:
            directory = Path(temporary)
            for source in (ROOT / "std").rglob("*.ml"):
                destination = directory / "std" / source.relative_to(ROOT / "std")
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(selected(source))
            provider = directory / "std/crypto/_macos.ml"
            source = provider.read_text()
            # Exclude the unrelated Security/CF adapter from this Linux-only
            # algorithm fixture. Its full-width pointer builtins are Darwin-only.
            source = source.replace("import std._macos_security as cf", "import std.crypto._openssl as oracle")
            source = re.sub(r"(?ms)^function ecdsaP256Verify\([^\n]*\).*?^end function", "", source)
            source += '''
extern function _testEcb() from "libcrypto.so.3" symbol "EVP_aes_256_ecb" returns ptr
extern function _testPadding(context as ptr, padding as i32) from "libcrypto.so.3" symbol "EVP_CIPHER_CTX_set_padding" returns i32
'''
            replacements = {
                "_aesNew": '''function _aesNew(key)
  context = oracle._cipherContextNew()
  if context == 0 then return 0 end if
  if oracle._encryptInit(context, _testEcb(), 0, nativeBytesPtr(key), 0) != 1 then oracle._cipherContextFree(context); return 0 end if
  _testPadding(context, 0)
  return context
end function''',
                "_aesBlock": '''function _aesBlock(context, input)
  output = bytes(16, 0)
  actual = bytes(4, 0)
  if oracle._encryptUpdate(context, nativeBytesPtr(output), actual, nativeBytesPtr(input), 16) != 1 then return end if
  if actual[0] != 16 then return end if
  return output
end function''',
                "_aesClose": '''function _aesClose(context)
  oracle._cipherContextFree(context)
end function''',
            }
            for name, replacement in replacements.items():
                source, count = re.subn(r"(?ms)^function " + re.escape(name) + r"\([^\n]*\).*?^end function", lambda _: replacement, source)
                self.assertEqual(count, 1)
            provider.write_text(source)
            program = directory / "crypto.ml"
            program.write_text('''import std.crypto._macos as mac
import std.crypto._openssl as oracle
import std.encoding.hex as hex
function main(args)
  privateKey = hex.decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
  peer = hex.decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
  output = bytes(32, 0)
  print mac.x25519Public(privateKey, output)
  print hex.encode(output)
  print mac.x25519(privateKey, peer, output)
  print hex.encode(output)
  print mac.x25519(privateKey, bytes(32, 0), output)
  print hex.encode(output)
  print hex.encode(mac._gMultiply(hex.decode("0388dace60b6a392f328c2b971b2fe78"), hex.decode("66e94bd4ef8a2c3b884cfa59ca342b2e")))
  allGood = true
  for nonceLength = 12 to 16
    for tagLength = 12 to 16
      for length = 0 to 65
        key = bytes(32, 0x42)
        nonce = bytes(nonceLength, 0x33)
        aad = bytes(17, 0x19)
        plaintext = bytes(length, 0x51)
        sealed = bytes(length + tagLength, 0)
        expected = bytes(length + tagLength, 0)
        if not mac.aesGcm(true, key, nonce, aad, plaintext, sealed, tagLength) then allGood = false end if
        if not oracle.aesGcm(true, key, nonce, aad, plaintext, expected, tagLength) then allGood = false end if
        if not bytesConstantTimeEquals(sealed, expected) then allGood = false end if
        recovered = bytes(length, 0)
        if not mac.aesGcm(false, key, nonce, aad, sealed, recovered, tagLength) then allGood = false end if
        if not bytesConstantTimeEquals(recovered, plaintext) then allGood = false end if
        sealed[len(sealed) - 1] = sealed[len(sealed) - 1] ^ 1
        fillBytes(recovered, 0, len(recovered), 0xA5)
        if mac.aesGcm(false, key, nonce, aad, sealed, recovered, tagLength) then allGood = false end if
        if not bytesConstantTimeEquals(recovered, bytes(length, 0)) then allGood = false end if
      end for
    end for
  end for
  print allGood
  return 0
end function
''')
            parser.set_compile_target("windows-x64")
            binary = directory / "crypto"
            compiled = subprocess.run([sys.executable, str(ROOT / "mlc_win64.py"), str(program), str(binary), "--target", "linux-x64", "-I", str(directory)], cwd=directory, capture_output=True, timeout=120)
            self.assertEqual(compiled.returncode, 0, (compiled.stdout + compiled.stderr).decode(errors="replace"))
            binary.chmod(0o755)
            result = subprocess.run([str(binary)], capture_output=True, timeout=90)
            self.assertEqual(result.returncode, 0, (result.stdout + result.stderr).decode(errors="replace"))
            self.assertEqual(result.stdout.decode().splitlines(), [
                "true", "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
                "true", "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
                "false", "0" * 64, "5e2ec746917062882c85b0685353deb7", "true",
            ])


class DarwinFrameworkValueTests(unittest.TestCase):
    def test_coremedia_layouts_clock_conversion_event_ring_and_tls_version_gate(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("portable fixture executes native Linux code")
        with tempfile.TemporaryDirectory(prefix="minilang_darwin_frameworks_") as temporary:
            directory = Path(temporary)
            for source in (ROOT / "std").rglob("*.ml"):
                destination = directory / "std" / source.relative_to(ROOT / "std")
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(selected(source))
            # Execute only exact pure declarations/functions in this host
            # fixture. Apple calls and f32/pointer bridges are compiled in the
            # separate full ARM64 gate; no native success stub is substituted.
            import re
            media_source = directory / "std/_macos_media.ml"
            media_text = media_source.read_text()
            declarations = []
            for name in ("MediaTime", "MediaSize", "MediaRect", "MediaFloat"):
                declarations.append(re.search(r"(?ms)^binary struct " + name + r"\n.*?^end struct", media_text).group(0))
            declarations.append(re.search(r"(?ms)^struct MediaState\n.*?^end struct", media_text).group(0))
            for name in ("_milliseconds", "_enqueue", "_transition"):
                declarations.append(re.search(r"(?ms)^function " + name + r"\([^\n]*\).*?^end function", media_text).group(0))
            media_source.write_text("package std._macos_media\n" + "\n".join(declarations))
            midi_source = directory / "std/_macos_midi.ml"
            midi_text = midi_source.read_text()
            declarations = [re.search(r"(?ms)^binary struct " + name + r"\n.*?^end struct", midi_text).group(0)
                            for name in ("MidiDouble", "MidiLoopInfo", "MidiComponentDescription")]
            midi_source.write_text("package std._macos_midi\n" + "\n".join(declarations))
            # Generic Darwin callbacks are deliberately unavailable to the
            # Linux backend. Extract only the two pure metadata functions;
            # complete TLS emission is covered by the ARM64 compile gate.
            tls_source = directory / "std/tls/_macos.ml"
            tls_text = tls_source.read_text()
            tls_source.write_text("package std.tls._macos\n" + "\n".join(
                re.search(r"(?m)^function " + name + r"\([^\n]*", tls_text).group(0)
                for name in ("_supportsVersion", "providerName")))
            program = directory / "values.ml"
            program.write_text(r'''import std._macos_media as media
import std._macos_midi as midi
import std.tls._macos as securetransport
import std.encoding.hex as hex
extern function copyMemory(output as bytes, source as ptr, count as u64) from "libc.so.6" symbol "memcpy" returns ptr
function dump(value)
  size = nativeBinarySize(value)
  output = bytes(size, 0)
  copyMemory(output, nativeBinaryPtr(value), size)
  print size
  print hex.encode(output)
end function
function main(args)
  dump(media.MediaTime(1234567890123, 600, 1, 0))
  dump(media.MediaSize(-1.5, 1920.25))
  dump(media.MediaRect(0.0, 0.0, 640.0, 480.0))
  dump(media.MediaFloat(0.25))
  dump(midi.MidiDouble(3.25))
  dump(midi.MidiLoopInfo(2.5, 0, 0))
  dump(midi.MidiComponentDescription(0x61756f75, 0x64656620, 0x6170706c, 0, 0))
  print media._milliseconds(media.MediaTime(90061, 1000, 1, 0))
  print media._milliseconds(media.MediaTime(1001, 30, 1, 0))
  print media._milliseconds(media.MediaTime(10, 0, 1, 0))
  print media._milliseconds(media.MediaTime(10, 1, 5, 0))
  print media._milliseconds(media.MediaTime(-10, 1, 1, 0))
  state = media.MediaState(0, 0, 0, 0, 0, false, false, false, false, 1.0, 0, 0, 0, array(32), 0, 0, 0, "", false)
  for i = 1 to 40
    media._enqueue(state, i, i, "event " + i)
  end for
  print state.eventCount
  print state.events[state.eventHead][0]
  media._transition(state, 2)
  print state.state
  print state.events[(state.eventHead + state.eventCount - 1) % 32][0]
  print securetransport._supportsVersion("1.2")
  print securetransport._supportsVersion("1.3")
  print securetransport.providerName()
  return 0
end function
''')
            parser.set_compile_target("windows-x64")
            binary = directory / "values"
            built = subprocess.run([sys.executable, str(ROOT / "mlc_win64.py"), str(program), str(binary), "--target", "linux-x64", "-I", str(directory)], cwd=directory, capture_output=True, timeout=120)
            self.assertEqual(built.returncode, 0, (built.stdout + built.stderr).decode(errors="replace"))
            binary.chmod(0o755)
            executed = subprocess.run([str(binary)], capture_output=True, timeout=30)
            self.assertEqual(executed.returncode, 0, (executed.stdout + executed.stderr).decode(errors="replace"))
            self.assertEqual(executed.stdout.decode().splitlines(), [
                "24", struct.pack("<qiIq", 1234567890123, 600, 1, 0).hex(),
                "16", struct.pack("<dd", -1.5, 1920.25).hex(),
                "32", struct.pack("<dddd", 0, 0, 640, 480).hex(),
                "4", struct.pack("<f", 0.25).hex(),
                "8", struct.pack("<d", 3.25).hex(),
                "16", struct.pack("<dii", 2.5, 0, 0).hex(),
                "20", struct.pack("<IIIII", 0x61756f75, 0x64656620, 0x6170706c, 0, 0).hex(),
                "90061", "33366", "-1", "-1", "-1",
                "32", "9", "2", "1", "true", "false",
                "Apple SecureTransport (TLS 1.2)",
            ])


@unittest.skipUnless(importlib.util.find_spec("unicorn") is not None, "Unicorn runs the ARM64 socket ABI probe")
class DarwinSocketABIExecutionTests(unittest.TestCase):
    def test_socket_name_flags_and_broadcast(self):
        from macos_emulator import run_macho

        source_text = '''import std.net as net
function main(args)
  print net.localPort(3)
  print net.setNonBlocking(3, true)
  print net.setBroadcast(3, true)
  return 0
end function
'''
        compilers = [("python", [sys.executable, str(ROOT / "mlc_win64.py")])]
        alternate = os.environ.get("MINILANG_MACOS_ML_COMPILER")
        if alternate:
            compilers.append(("self-hosted", [alternate]))
        with tempfile.TemporaryDirectory(prefix="minilang_darwin_socket_") as temporary:
            source = Path(temporary) / "socket.ml"
            source.write_text(source_text, encoding="utf-8")
            for name, command in compilers:
                with self.subTest(compiler=name):
                    output = source.with_suffix("." + name + ".macho")
                    built = subprocess.run(command + [str(source), str(output), "--target", "macos-arm64", "-I", str(ROOT)], capture_output=True, timeout=90)
                    self.assertEqual(built.returncode, 0, (built.stdout + built.stderr).decode(errors="replace"))
                    calls = []

                    def getsockname(machine, args):
                        self.assertEqual(args[0], 3)
                        machine.mem_write(args[1], bytes([16, 2, 1, 187, 127, 0, 0, 1] + [0] * 8))
                        machine.mem_write(args[2], struct.pack("<I", 16))
                        return 0

                    def fcntl(machine, args):
                        calls.append(("fcntl", args[1], args[2]))
                        return 0x80 if args[1] == 3 else 0

                    def setsockopt(machine, args):
                        calls.append(("setsockopt", args[1], args[2]))
                        self.assertEqual(struct.unpack("<I", machine.mem_read(args[3], 4))[0], 1)
                        return 0

                    actual = run_macho(output.read_bytes(), native_functions={
                        "getsockname": getsockname, "fcntl": fcntl, "setsockopt": setsockopt,
                    })
                    self.assertEqual(actual, (b"443\ntrue\ntrue\n", 0))
                    self.assertEqual(calls, [("fcntl", 3, 0), ("fcntl", 4, 0x84), ("setsockopt", 0xFFFF, 0x20)])

    def test_ipv4_ipv6_resolver_layout(self):
        from macos_emulator import run_macho

        source_text = '''import std.net as net
function main(args)
  print net.formatIPv4(net.resolveIPv4("example.test"))
  print net.resolve("example.test")[0]
  print net.resolveIPv6("example.test")[0]
  interfaces = net.ipv4Interfaces()
  print net.formatIPv4(interfaces[0].address)
  print interfaces[0].isUp
  print interfaces[0].supportsMulticast
  return 0
end function
'''
        compilers = [("python", [sys.executable, str(ROOT / "mlc_win64.py")])]
        alternate = os.environ.get("MINILANG_MACOS_ML_COMPILER")
        if alternate:
            compilers.append(("self-hosted", [alternate]))
        with tempfile.TemporaryDirectory(prefix="minilang_darwin_resolver_") as temporary:
            source = Path(temporary) / "resolver.ml"
            source.write_text(source_text, encoding="utf-8")
            for name, command in compilers:
                with self.subTest(compiler=name):
                    output = source.with_suffix("." + name + ".macho")
                    built = subprocess.run(command + [str(source), str(output), "--target", "macos-arm64", "-I", str(ROOT)], capture_output=True, timeout=90)
                    self.assertEqual(built.returncode, 0, (built.stdout + built.stderr).decode(errors="replace"))
                    base = 0x5000000000
                    allocated = False
                    releases = []

                    def getaddrinfo(machine, args):
                        nonlocal allocated
                        self.assertEqual(bytes(machine.mem_read(args[0], 13)), b"example.test\0")
                        self.assertIn(struct.unpack("<I", machine.mem_read(args[2] + 4, 4))[0], (0, 2))
                        if not allocated:
                            machine.mem_map(base, 4096)
                            allocated = True
                        machine.mem_write(base + 32, struct.pack("<Q", base + 128))
                        machine.mem_write(base + 40, struct.pack("<Q", base + 64))
                        machine.mem_write(base + 64 + 32, struct.pack("<Q", base + 160))
                        machine.mem_write(base + 64 + 40, struct.pack("<Q", 0))
                        machine.mem_write(base + 128, bytes([16, 2, 0, 0, 127, 0, 0, 1] + [0] * 8))
                        machine.mem_write(base + 160, bytes([28, 30, 0, 0, 0, 0, 0, 0] + [0] * 15 + [1] + [0] * 4))
                        machine.mem_write(args[3], struct.pack("<Q", base))
                        return 0

                    def freeaddrinfo(machine, args):
                        releases.append(args[0])
                        return 0

                    def getifaddrs(machine, args):
                        machine.mem_write(base + 256, bytes(48))
                        machine.mem_write(base + 272, struct.pack("<I", 0x8001))
                        machine.mem_write(base + 280, struct.pack("<Q", base + 320))
                        machine.mem_write(base + 320, bytes([16, 2, 0, 0, 10, 0, 0, 1] + [0] * 8))
                        machine.mem_write(args[0], struct.pack("<Q", base + 256))
                        return 0

                    def freeifaddrs(machine, args):
                        releases.append(args[0])
                        return 0

                    actual = run_macho(output.read_bytes(), native_functions={
                        "getaddrinfo": getaddrinfo, "freeaddrinfo": freeaddrinfo,
                        "getifaddrs": getifaddrs, "freeifaddrs": freeifaddrs,
                    })
                    self.assertEqual(actual, (b"127.0.0.1\n::1\n::1\n10.0.0.1\ntrue\ntrue\n", 0))
                    self.assertEqual(releases, [base, base, base, base + 256])


class DarwinProviderCompilationTests(unittest.TestCase):
    """Compile complete provider function bodies, not just parsed declarations."""

    def test_1_3_49_portable_stdlib_runs_on_arm64(self):
        from macos_emulator import run_macho

        commands = [("python", [sys.executable, str(ROOT / "mlc_win64.py")])]
        alternate = os.environ.get("MINILANG_MACOS_ML_COMPILER")
        if alternate:
            commands.append(("self-hosted", [alternate]))
        fixtures = (
            ("app_stdlib.ml", b"OK application stdlib\n", 25_000_000),
            ("macos_bigint_portable.ml", b"820042514716668841\n", 2_000_000),
            ("linear_algebra.ml2", b"Linear algebra OK\n", 25_000_000),
        )
        with tempfile.TemporaryDirectory(prefix="minilang_darwin_portable_") as temporary:
            for fixture, expected, limit in fixtures:
                for name, prefix in commands:
                    with self.subTest(fixture=fixture, compiler=name):
                        image = Path(temporary) / (fixture + "." + name + ".macho")
                        built = subprocess.run(
                            prefix + [str(ROOT / "tests" / fixture), str(image),
                                      "--target", "macos-arm64", "-I", str(ROOT)],
                            capture_output=True, timeout=180,
                        )
                        self.assertEqual(built.returncode, 0, (built.stdout + built.stderr).decode(errors="replace"))
                        self.assertEqual(run_macho(image.read_bytes(), instruction_limit=limit), (expected, 0))

    def test_every_darwin_provider_compiles_with_managed_arm64_backend(self):
        modules = (
            "platform", "_macos_fs", "io/file", "process", "console", "time",
            "net", "memory", "math", "threading", "_macos_security",
            "crypto/_macos", "tls/_macos", "_macos_media", "_macos_midi", "video", "audio",
            "concurrent/shared_value",
            "cli", "compress/deflate", "compress/gzip", "compress/zip",
            "compress/zlib", "encoding/csv", "encoding/toml", "encoding/utf8",
            "io/buffered", "io/temp", "log", "math/bigint", "math/matrix",
            "math/vector", "math/_linear", "net/http", "net/url",
            "process/_child", "time/rfc3339",
        )
        alternate = os.environ.get("MINILANG_MACOS_ML_COMPILER")
        with tempfile.TemporaryDirectory(prefix="minilang_darwin_compile_") as temporary:
            directory = Path(temporary)
            for module in modules:
                path = ROOT / "std" / (module + ".ml")
                nodes = parse_source(selected(path), str(path))
                names = [node.name for node in nodes if isinstance(node, parser.FunctionDef)]
                source = directory / (module.replace("/", "_") + ".ml")
                source.write_text("import std." + module.replace("/", ".") + " as provider\n"
                                  + "function main(args)\n  callbacks = ["
                                  + ", ".join("provider." + name for name in names)
                                  + "]\n  print len(callbacks)\n  return 0\nend function\n")
                commands = [("python", [sys.executable, str(ROOT / "mlc_win64.py")])]
                if alternate:
                    commands.append(("self-hosted", [alternate]))
                for name, prefix in commands:
                    with self.subTest(module=module, compiler=name):
                        output = source.with_suffix("." + name + ".macho")
                        built = subprocess.run(prefix + [str(source), str(output), "--target", "macos-arm64", "-I", str(ROOT)], capture_output=True, timeout=180)
                        self.assertEqual(built.returncode, 0, (built.stdout + built.stderr).decode(errors="replace"))
                        image = output.read_bytes()
                        self.assertEqual(struct.unpack_from("<II", image), (0xFEEDFACF, 0x0100000C))
                        for forbidden in (b"libc.so.6", b"libm.so", b"libcrypto.so", b"libssl.so", b"kernel32.dll", b"libminilang_"):
                            self.assertFalse(forbidden in image, f"{module} imports {forbidden!r} on macOS")
        parser.set_compile_target("windows-x64")




@unittest.skipUnless(importlib.util.find_spec("unicorn") is not None,
                     "requires optional test-only Unicorn")
class DarwinFrameworkABITests(unittest.TestCase):
    """Independent ABI doubles exercise emitted code; not native Apple APIs."""
    def run_image(self, source, libraries=None):
        from mlc.compiler import compile_to_exe
        sys.path.insert(0, str(ROOT / "tests"))
        from macos_emulator import run_macho
        with tempfile.TemporaryDirectory(prefix="minilang_framework_abi_") as temporary:
            path = Path(temporary) / "probe.ml"
            path.write_text(source)
            image = path.with_suffix(".macho")
            alternate = os.environ.get("MINILANG_MACOS_ML_COMPILER")
            if alternate:
                built = subprocess.run([alternate, str(path), str(image), "--target", "macos-arm64",
                                        "-I", str(ROOT), "--heap-reserve", "16777216",
                                        "--heap-commit", "65536", "--heap-grow", "16384"],
                                       capture_output=True, timeout=180)
                self.assertEqual(built.returncode, 0, (built.stdout + built.stderr).decode(errors="replace"))
            else:
                compile_to_exe(str(path), str(image), target="macos-arm64", include_dirs=[str(ROOT)],
                               heap_config={"reserve_bytes": 16 * 1024 * 1024,
                                            "commit_bytes": 65536, "grow_min_bytes": 16384})
            return run_macho(image.read_bytes(), instruction_limit=25_000_000,
                             native_libraries=libraries or {})

    def test_darwin_mutex_semaphore_event_timeouts_and_managed_thread_handoff(self):
        result = self.run_image(r'''import std.threading as threading
import std.time as time
handoff = void
completed = void
function worker(args)
  if not handoff.acquire() then return -1 end if
  gc_collect()
  if not completed.set() then return -2 end if
  return 42
end function
function main(args)
  global handoff, completed
  print time.ticks() >= 0
  lock = threading.Lock.new()
  print lock.acquire() and lock.acquire()
  print lock.release() and lock.release() and lock.close()
  handoff = threading.Semaphore.new(0, 2)
  print not handoff.tryAcquire()
  print not handoff.releaseMany(3)
  print handoff.releaseMany(2)
  print handoff.acquireFor(0) and handoff.acquireFor(0)
  print not handoff.acquireFor(1)
  completed = threading.Event.new(false, false)
  active = Thread(worker)
  print active.Start(void)
  print handoff.release()
  print completed.waitFor(1000)
  print not completed.tryWait()
  print active.Join(1000)
  print active.Result() == 42
  print active.Close()
  print completed.close() and handoff.close()
  manual = threading.Event.new(true, false)
  print not manual.waitFor(1)
  print manual.set()
  print manual.waitFor(0) and manual.waitFor(0)
  print manual.reset() and not manual.tryWait()
  print manual.close()
  return 0
end function
''')
        self.assertEqual(result, (b"true\n" * 21, 0))

    def test_cf_vectors_preserve_full_width_object_pointer_bits_across_gc(self):
        result = self.run_image(r'''import std._macos_security as cf
import std.encoding.hex as hex
function main(args)
  raw = hex.decode("efcdab89674523e1")
  object = nativePointerRead(nativeBytesPtr(raw))
  values = [object, 0, 0x1234]
  gc_collect()
  vector = cf._pointers(values)
  print typeof(object)
  print hex.encode(vector)
  copied = nativePointerRead(nativeBytesPtr(vector))
  destination = bytes(8, 0)
  nativePointerWrite(nativeBytesPtr(destination), copied)
  print hex.encode(destination)
  return 0
end function
''')
        self.assertEqual(result, (b"pointer\nefcdab89674523e100000000000000003412000000000000\nefcdab89674523e1\n", 0))

    def test_midi_operation_errors_remain_drainable_without_refresh(self):
        failures = []
        disposed = []
        def fail(name, status):
            def call(machine, args):
                failures.append(name)
                return status
            return call
        def dispose(name):
            def call(machine, args):
                disposed.append(name)
                return 0
            return call
        # Deliberately omit MusicPlayerGetTime: draining a terminal error must
        # not try to refresh the failed native player.
        library = {
            "AudioUnitSetParameter": fail("volume", -111),
            "MusicPlayerSetPlayRateScalar": fail("rate", -222),
            "MusicTrackSetProperty": fail("loop", -333),
            "MusicPlayerStop": lambda machine, args: 0,
            "DisposeMusicPlayer": dispose("player"),
            "DisposeMusicSequence": dispose("sequence"),
        }
        result = self.run_image(r'''import std._macos_midi as midi
function probe(operation)
  state = midi.MidiState(0x440000, 0x110000, 0x220000, 0x330000, [0x100], 4.0, 2000, 0.0, 1.0, 1.0, false, false, 2, array(32), 0, 0, 0, "", false)
  midi._enqueue(state, 1, 0, "ready")
  result = 1
  if operation == 0 then result = midi.setVolume(state, 0.5) end if
  if operation == 1 then result = midi.setRate(state, 1.5) end if
  if operation == 2 then result = midi.setLoop(state, 1) end if
  print result == 0 and state.state == 8
  event = midi.pollEvent(state)
  print event[0] == 1 and event[2] == "ready"
  event = midi.pollEvent(state)
  print event[0]
  print event[1]
  print event[2]
  print midi.pollEvent(state) is void
  print midi.setVolume(state, 1.0) == 0
  print midi.close(state) == 1
  print midi.pollEvent(state) is void
end function
function main(args)
  for i = 0 to 2
    probe(i)
  end for
  return 0
end function
''', {
            "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox": library,
            "/usr/lib/libSystem.B.dylib": {"pthread_main_np": lambda machine, args: 1},
        })
        expected = []
        for operation, status in (("output volume", -111), ("playback rate", -222), ("track loop configuration", -333)):
            expected += ["true", "true", "8", str(status),
                         f"AudioToolbox {operation} failed, OSStatus {status}",
                         "true", "true", "true", "true"]
        self.assertEqual(result, (("\n".join(expected) + "\n").encode(), 0))
        self.assertEqual(failures, ["volume", "rate", "loop"])
        self.assertEqual(disposed, ["player", "sequence"] * 3)

    def test_media_loop_loading_factory_duration_guards_and_view_retains(self):
        # Public Objective-C selectors and ownership are modeled independently.
        # Unexpected selectors fail; this does not emulate Apple playback.
        player, item, layer, view, parent = 0x110000, 0x220000, 0x330000, 0x440000, 0x550000
        classes = {"NSAutoreleasePool": 0x1000, "NSInvocation": 0x2000, "AVPlayerLooper": 0x3000}
        selectors, reverse_selectors, signatures, invocations = {}, {}, {}, {}
        refs = {player: 1, item: 1, layer: 1, view: 1, parent: 1}
        model = {"case": 0, "pool": False, "autoreleased": [], "next": 0x800000}
        mutations, factories, view_ownership, frames = [], [], [], []
        specs = {"duration": (24, 2), "currentTime": (24, 2), "presentationSize": (16, 2),
                 "bounds": (32, 2), "seekToTime:": (0, 3), "setFrame:": (0, 3), "setWantsLayer:": (0, 3)}
        durations = {0: (4, 1, 1, 0), 1: (0, 1, 1, 0), 2: (4, 1, 0, 0),
                     3: (4, 1, 17, 0), 4: (-1, 1, 1, 0), 5: (4, 0, 1, 0), 6: (1, 10000, 1, 0)}
        def fresh():
            model["next"] += 16
            return model["next"]
        def cstring(machine, address):
            data = bytearray()
            while machine.mem_read(address + len(data), 1) != b"\0":
                data += machine.mem_read(address + len(data), 1)
            return data.decode()
        def selector(machine, args):
            name = cstring(machine, args[0])
            if name not in selectors:
                pointer = fresh()
                selectors[name] = pointer
                reverse_selectors[pointer] = name
            return selectors[name]
        def configure(machine, args):
            model["case"] = args[0]
            return 0
        def send(machine, args):
            receiver, selector_id = args[:2]
            name = reverse_selectors[selector_id]
            if receiver in refs:
                self.assertGreater(refs[receiver], 0, f"message {name} to released object {receiver:x}")
            if name == "new" and receiver == classes["NSAutoreleasePool"]:
                self.assertFalse(model["pool"])
                model["pool"] = True
                return 0x700000
            if name == "drain" and receiver == 0x700000:
                for pointer in model["autoreleased"]:
                    refs[pointer] -= 1
                model["autoreleased"] = []
                model["pool"] = False
                return 0
            if name in ("retain", "release"):
                refs[receiver] += 1 if name == "retain" else -1
                if receiver == view:
                    view_ownership.append((name, refs[receiver]))
                return receiver if name == "retain" else 0
            if name == "playerLooperWithPlayer:templateItem:":
                self.assertEqual(receiver, classes["AVPlayerLooper"])
                self.assertEqual(args[2:4], [player, item])
                self.assertEqual(model["case"], 6)
                looper = fresh()
                refs[looper] = 1
                model["autoreleased"].append(looper)
                factories.append(looper)
                return looper
            if name == "methodSignatureForSelector:":
                target = reverse_selectors[args[2]]
                self.assertIn(target, specs)
                signature = fresh()
                signatures[signature] = target
                return signature
            if receiver in signatures:
                target = signatures[receiver]
                if name == "methodReturnLength":
                    return specs[target][0]
                if name == "numberOfArguments":
                    return specs[target][1]
            if name == "invocationWithMethodSignature:":
                self.assertEqual(receiver, classes["NSInvocation"])
                invocation = fresh()
                invocations[invocation] = {"method": signatures[args[2]]}
                return invocation
            if receiver in invocations:
                invocation = invocations[receiver]
                target = invocation["method"]
                if name == "setTarget:":
                    invocation["receiver"] = args[2]
                    return 0
                if name == "setSelector:":
                    self.assertEqual(reverse_selectors[args[2]], target)
                    return 0
                if name == "setArgument:atIndex:":
                    self.assertEqual(args[3], 2)
                    invocation["argument"] = bytes(machine.mem_read(args[2], 32 if target == "setFrame:" else 24))
                    return 0
                if name == "invoke":
                    if target == "duration":
                        invocation["result"] = struct.pack("<qiIq", *durations[model["case"]])
                    elif target == "currentTime":
                        invocation["result"] = struct.pack("<qiIq", 0, 1000, 1, 0)
                    elif target == "presentationSize":
                        invocation["result"] = struct.pack("<dd", 0, 0)
                    elif target == "bounds":
                        invocation["result"] = struct.pack("<dddd", 0, 0, 640, 480)
                    elif target == "setFrame:":
                        self.assertEqual(invocation["receiver"], layer)
                        frames.append(invocation["argument"])
                    else:
                        self.assertEqual(target, "seekToTime:")
                        self.assertEqual(invocation["receiver"], player)
                    return 0
                if name == "getReturnValue:":
                    machine.mem_write(args[2], invocation["result"])
                    return 0
            if name == "status":
                return 0 if receiver == item and model["case"] == 0 else 1
            if name == "currentItem":
                self.assertEqual(receiver, player)
                return item
            if name == "timeControlStatus":
                return 0
            if name in ("removeAllItems", "insertItem:afterItem:", "setActionAtItemEnd:", "disableLooping"):
                mutations.append((model["case"], name))
                return 0
            if name in ("removeFromSuperlayer", "setWantsLayer:", "addSublayer:", "pause"):
                return 0
            if name == "layer" and receiver == view:
                return parent
            self.fail(f"unexpected Objective-C selector {name!r} on {receiver:x}")
        result = self.run_image(r'''import std._macos_media as media
extern function configure(kind as i32) from "/test/media-state.dylib" symbol "configure" returns i32
function main(args)
  state = media.MediaState(0x110000, 0x220000, 0, 0x330000, 0, false, false, false, false, 1.0, 1, 0, 0, array(32), 0, 0, 0, "", false)
  configure(0)
  print media.setLoop(state, 1) == 1
  print state.loopEnabled and state.looper == 0
  print media.state(state) == 1
  print media.setLoop(state, 0) == 1
  print not state.loopEnabled and state.looper == 0
  for invalid = 1 to 5
    configure(invalid)
    print media.setLoop(state, 1) == 0
    print not state.loopEnabled and state.looper == 0
  end for
  configure(0)
  print media.setLoop(state, 1) == 1
  configure(6)
  print media.state(state) == 2
  print state.looper != 0
  print media.setLoop(state, 1) == 1
  print media.setLoop(state, 0) == 1
  print state.looper == 0
  state.view = 0x440000
  print media.attach(state, 0x440000) == 1
  print media.close(state) == 1
  return 0
end function
''', {
            "/usr/lib/libobjc.A.dylib": {
                "objc_getClass": lambda machine, args: classes[cstring(machine, args[0])],
                "sel_registerName": selector, "objc_msgSend": send,
            },
            "/usr/lib/libSystem.B.dylib": {"pthread_main_np": lambda machine, args: 1},
            "/test/media-state.dylib": {"configure": configure},
        })
        self.assertEqual(result, (b"true\n" * 23, 0))
        self.assertEqual(len(factories), 1)
        self.assertTrue(mutations)
        self.assertTrue(all(case == 6 for case, name in mutations), mutations)
        self.assertEqual(refs[factories[0]], 0)
        self.assertEqual(view_ownership, [("retain", 2), ("release", 1), ("release", 0)])
        self.assertEqual(frames, [struct.pack("<dddd", 0, 0, 640, 480)])
        for object in (player, item, layer, view):
            self.assertEqual(refs[object], 0)

    def test_midi_ffi_layouts_playback_controls_and_disposal_order(self):
        from unicorn import arm64_const as arm
        model = {"beat": 0.0, "loads": 0}
        calls, volumes, rates, loop_records = [], [], [], []
        sequence, graph, unit, player = 0x110000, 0x220000, 0x330000, 0x440000
        def write_pointer(machine, address, value):
            machine.mem_write(address, struct.pack("<Q", value))
        def write_u32(machine, address, value):
            machine.mem_write(address, struct.pack("<I", value))
        def fp(machine):
            return struct.unpack("<d", struct.pack("<Q", machine.reg_read(arm.UC_ARM64_REG_D0)))[0]
        def output_pointer(value):
            def call(machine, args):
                write_pointer(machine, args[0], value)
                return 0
            return call
        def sequence_load(machine, args):
            self.assertEqual(args[:4], [sequence, 0x1234, 0, 0])
            model["loads"] += 1
            return 0 if model["loads"] == 1 else -123
        def track_count(machine, args):
            write_u32(machine, args[1], 2)
            return 0
        def track_at(machine, args):
            write_pointer(machine, args[2], 0x100 + args[1])
            return 0
        def tempo_track(machine, args):
            write_pointer(machine, args[1], 0x102)
            return 0
        def track_get(machine, args):
            self.assertEqual(args[1], 5)
            self.assertEqual(struct.unpack("<I", machine.mem_read(args[3], 4))[0], 8)
            machine.mem_write(args[2], struct.pack("<d", {0x100: 2.0, 0x101: 4.0, 0x102: 0.0}[args[0]]))
            return 0
        def track_set(machine, args):
            expected_size = 8 if args[1] == 5 else 16
            self.assertEqual(args[3], expected_size)
            data = bytes(machine.mem_read(args[2], expected_size))
            loop_records.append((args[0], args[1], data))
            return 0
        def get_graph(machine, args):
            write_pointer(machine, args[1], graph)
            return 0
        def graph_is_open(machine, args):
            machine.mem_write(args[1], b"\0")
            return 0
        def node_count(machine, args):
            write_u32(machine, args[1], 2)
            return 0
        def node_at(machine, args):
            write_u32(machine, args[2], 10 + args[1])
            return 0
        def node_info(machine, args):
            kind = 0x61756f75 if args[1] == 11 else 0x61756d75
            machine.mem_write(args[2], struct.pack("<IIIII", kind, 0, 0x6170706c, 0, 0))
            write_pointer(machine, args[3], unit)
            return 0
        def seconds(machine, args):
            machine.mem_write(args[1], struct.pack("<d", fp(machine) / 2))
            return 0
        def beats(machine, args):
            machine.mem_write(args[1], struct.pack("<d", fp(machine) * 2))
            return 0
        def get_time(machine, args):
            machine.mem_write(args[1], struct.pack("<d", model["beat"]))
            return 0
        def set_time(machine, args):
            model["beat"] = fp(machine)
            return 0
        def rate(machine, args):
            rates.append(fp(machine))
            return 0
        def volume(machine, args):
            self.assertEqual(args[:5], [unit, 14, 0, 0, 0])
            volumes.append(struct.unpack("<f", struct.pack("<I", machine.reg_read(arm.UC_ARM64_REG_S0)))[0])
            return 0
        def record(name):
            def call(machine, args):
                calls.append(name)
                return 0
            return call
        library = {
            "NewMusicSequence": output_pointer(sequence), "DisposeMusicSequence": record("dispose sequence"),
            "MusicSequenceFileLoad": sequence_load, "MusicSequenceGetTrackCount": track_count,
            "MusicSequenceGetIndTrack": track_at, "MusicSequenceGetTempoTrack": tempo_track,
            "MusicTrackGetProperty": track_get, "MusicTrackSetProperty": track_set,
            "MusicSequenceGetAUGraph": get_graph, "AUGraphIsOpen": graph_is_open,
            "AUGraphOpen": record("open graph"), "AUGraphGetNodeCount": node_count,
            "AUGraphGetIndNode": node_at, "AUGraphNodeInfo": node_info,
            "NewMusicPlayer": output_pointer(player), "DisposeMusicPlayer": record("dispose player"),
            "MusicPlayerSetSequence": record("set sequence"), "MusicPlayerPreroll": record("preroll"),
            "MusicPlayerStart": record("start"), "MusicPlayerStop": record("stop"),
            "MusicPlayerGetTime": get_time, "MusicPlayerSetTime": set_time,
            "MusicPlayerSetPlayRateScalar": rate, "AudioUnitSetParameter": volume,
            "MusicSequenceGetSecondsForBeats": seconds, "MusicSequenceGetBeatsForSeconds": beats,
        }
        result = self.run_image(r'''import std._macos_midi as midi
extern function advance(beat as double) from "/test/midi-clock.dylib" symbol "advance" returns i32
function main(args)
  player = midi.open(0x1234)
  if player == 0 then print midi.errorMessage(); return 1 end if
  print midi.duration(player)
  print midi.pollEvent(player)[0]
  print midi.setVolume(player, 0.375)
  print midi.setMuted(player, 1)
  print midi.setRate(player, 1.25)
  print midi.setLoop(player, 1)
  print midi.play(player)
  advance(6.0)
  print midi.position(player)
  print midi.pause(player)
  print midi.setLoop(player, 0)
  print midi.setMuted(player, 0)
  print midi.seek(player, 1500)
  print midi.play(player)
  advance(5.0)
  print midi.refresh(player)
  print midi.position(player)
  print midi.close(player)
  print midi.close(player)
  print midi.open(0x1234) == 0
  print midi.errorMessage()
  return 0
end function
''', {
            "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox": library,
            "/usr/lib/libSystem.B.dylib": {"pthread_main_np": lambda machine, args: 1},
            "/test/midi-clock.dylib": {"advance": set_time},
        })
        expected = ["2000", "1", "1", "1", "1", "1", "1", "1000", "1", "1", "1", "1", "1", "7", "2000", "1", "1", "true", "AudioToolbox MIDI file load failed, OSStatus -123"]
        self.assertEqual(result, (("\n".join(expected) + "\n").encode(), 0))
        self.assertEqual(volumes, [1.0, 0.375, 0.0, 0.375])
        self.assertEqual(rates, [1.25])
        self.assertEqual(len(loop_records), 12)
        for index, (track, property, data) in enumerate(loop_records):
            self.assertEqual(track, 0x100 + (index % 6) // 2)
            if property == 5:
                self.assertEqual(data, struct.pack("<d", 4.0))
            else:
                self.assertEqual(data, struct.pack("<dii", 4.0 if index < 6 else 0.0, 0, 0))
        self.assertEqual(calls[-3:], ["dispose player", "dispose sequence", "dispose sequence"])


if __name__ == "__main__":
    unittest.main()
