"""Run SecureTransport failure cleanup through emitted ARM64.

The system models inject native failures and count owned CF references. They
do not implement TLS or PKCS12 cryptography; the native TLS gate does that.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from test_macos_network_tls import FOUNDATION, ROOT, SECURITY, SYSTEM, NetworkModel
from mlc.compiler import compile_to_exe
from macos_emulator import run_macho


class SecureTransportModel(NetworkModel):
    def __init__(self, case):
        super().__init__(case)
        self.closed_files = []
        self.created_certificates = []
        self.handshakes = 0
        self.imports = 0
        self.import_dictionary_reads = 0
        self.file = {
            "der": b"\x30\x82\xff\x00\x80DER-fixture",
            "pem-failure": (b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n"
                            b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"),
        }.get(case, b"PKCS12-model-fixture")

    def file_open(self, _machine, args):
        assert self.text(args[0]) in ("/test-ca", "/test-identity.p12")
        return 81

    def file_stat(self, machine, args):
        assert args[0] == 81
        machine.mem_write(args[1] + 96, struct.pack("<Q", len(self.file)))
        return 0

    def file_read(self, machine, args):
        assert args[0] == 81
        content = self.file[args[3]:args[3] + args[2]]
        machine.mem_write(args[1], content)
        return len(content)

    def file_close(self, _machine, args):
        # A caller-owned socket (13) must never be closed by TLS cleanup.
        assert args[0] == 81
        self.closed_files.append(args[0])
        return 0

    def data_create(self, machine, args):
        return self.object("cf-data", content=bytes(machine.mem_read(args[1], args[2])))

    def certificate_create(self, _machine, args):
        raw = self.objects[args[1]]["content"]
        assert raw == (self.file if self.case == "der" else b"\x01\x02\x03")
        result = self.object("certificate")
        self.created_certificates.append(result)
        return result

    def copy_trust(self, machine, args):
        assert self.objects[args[0]]["kind"] == "ssl-context"
        trust = self.object("trust")
        machine.mem_write(args[1], struct.pack("<Q", trust))
        return 0

    def handshake(self, _machine, args):
        assert self.objects[args[0]]["refs"] == 1
        self.handshakes += 1
        return -9841 if self.case == "auth-break" else 0

    def import_identity(self, machine, args):
        self.imports += 1
        self.identity = self.object("identity")
        certificate = self.object("certificate")
        self.chain = self.object("cf-array", entries=[certificate], children=[certificate])
        item = self.object("import-dictionary", children=[self.identity, self.chain])
        items = self.object("cf-array", entries=[item], children=[item])
        machine.mem_write(args[2], struct.pack("<Q", items))
        return 0

    def import_value(self, _machine, args):
        assert self.objects[args[0]]["kind"] == "import-dictionary"
        # Script the two documented import results: identity, then cert chain.
        # Exported pointer constants have only nonzero stub backing in this
        # loader model; their real values are covered by the native fixture.
        self.import_dictionary_reads += 1
        assert self.import_dictionary_reads <= 2
        return self.identity if self.import_dictionary_reads == 1 else self.chain

    def libraries(self):
        system = {
            "setsockopt": lambda _m, _a: -1 if self.case == "server-setup" else 0,
            "open": self.file_open,
            "fstat": self.file_stat,
            "pread": self.file_read,
            "close": self.file_close,
            "getenv": lambda _m, _a: 0,
        }
        foundation = {
            "CFRelease": lambda _m, a: self.release(a[0]),
            "CFStringCreateWithCString": lambda _m, _a: self.object("cf-string"),
            "CFDataCreate": self.data_create,
            "CFArrayCreate": self.array_create,
            "CFArrayGetCount": lambda _m, a: len(self.objects[a[0]]["entries"]),
            "CFArrayGetValueAtIndex": lambda _m, a: self.objects[a[0]]["entries"][a[1]],
            "CFDictionaryCreate": lambda _m, _a: self.object("cf-dictionary"),
            "CFDictionaryGetValue": self.import_value,
            "kCFBooleanTrue": lambda _m, _a: 0,
        }
        security = {
            "SSLCreateContext": lambda _m, _a: self.object("ssl-context"),
            "SSLSetIOFuncs": lambda _m, a: 0 if a[1] and a[2] else -1,
            "SSLSetConnection": lambda _m, a: 0 if a[1] == 13 else -1,
            "SSLSetProtocolVersionMin": lambda _m, a: 0 if a[1] == 8 else -1,
            "SSLSetProtocolVersionMax": lambda _m, a: 0 if a[1] == 8 else -1,
            "SSLSetPeerDomainName": lambda _m, _a: 0,
            "SSLSetSessionOption": lambda _m, _a: 0,
            "SSLHandshake": self.handshake,
            "SSLCopyPeerTrust": self.copy_trust,
            "SecPolicyCreateSSL": lambda _m, _a: 0,
            "SecCertificateCreateWithData": self.certificate_create,
            "SecPKCS12Import": self.import_identity,
            **{name: lambda _m, _a: 0 for name in (
                "kSecImportToMemoryOnly", "kSecImportExportPassphrase",
                "kSecImportItemIdentity", "kSecImportItemCertChain")},
        }
        return {library: {name: self.initialized(function) for name, function in functions.items()}
                for library, functions in ((SYSTEM, system), (FOUNDATION, foundation), (SECURITY, security))}


PROBE_SOURCE = r'''import std.tls._macos as provider
struct Options
  minimumVersion
  serverName
  verifyPeer
  sha256Pin
  caFile
  certificateReference
  privateKeyReference
  requireClientCertificate
end struct
function main(args)
  // Keep the entire provider reachable for the targeted std compilation gate.
  callbacks = [provider._fail, provider._supportsVersion, provider._errnoValue,
    provider._socketRead, provider._socketWrite, provider._new,
    provider._releaseCertificates, provider._certificate, provider._loadAnchors,
    provider._verifyPeer, provider._verifyTrust, provider.openClient,
    provider._serverIdentity, provider.openServer, provider.sendBytes,
    provider.sendRange, provider.receiveBytes, provider.shutdownStream,
    provider.closeStream, provider.providerName]
  mode = args[0]
  if mode == "der" or mode == "pem-failure" then
    result = try(provider._loadAnchors("/test-ca"))
    if mode == "der" then
      print len(result)
      provider._releaseCertificates(result)
    else
      print typeof(result) == "error"
    end if
    return 0
  end if
  options = Options("1.2", "localhost", true, void, void, "pfx:/test-identity.p12", void, false)
  result = void
  if mode == "server-setup" then
    result = try(provider.openServer(13, options))
  else
    result = try(provider.openClient(13, options))
  end if
  print typeof(result) == "error"
  gc_collect()
  return 0
end function
'''


@unittest.skipUnless(importlib.util.find_spec("unicorn"), "requires test-only Unicorn")
class SecureTransportCleanupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.images = []
        with tempfile.TemporaryDirectory(prefix="minilang_tls_cleanup_") as temporary:
            path = Path(temporary) / "test.ml"
            path.write_text(PROBE_SOURCE)
            image = path.with_suffix(".macho")
            compile_to_exe(str(path), str(image), target="macos-arm64", include_dirs=[str(ROOT)])
            cls.images.append(("python", image.read_bytes()))
            compiler = os.environ.get("MINILANG_MACOS_ML_COMPILER")
            if compiler:
                result = subprocess.run([compiler, str(path), str(image), "--target", "macos-arm64", "-I", str(ROOT)],
                                        capture_output=True, timeout=300)
                if result.returncode:
                    raise AssertionError((result.stdout + result.stderr).decode())
                cls.images.append(("self-hosted", image.read_bytes()))

    def run_case(self, case, expected=b"true\n"):
        for compiler, image in self.images:
            with self.subTest(compiler=compiler, case=case):
                model = SecureTransportModel(case)
                self.assertEqual(run_macho(image, native_libraries=model.libraries(),
                                          argv=("tls-cleanup", case)), (expected, 0))
                self.assertTrue(all(item["refs"] == 0 for item in model.objects.values()),
                                [(item["kind"], item["refs"]) for item in model.objects.values() if item["refs"]])
                yield model

    def test_auth_break_and_resumed_session_verification_errors_release_context(self):
        for case in ("auth-break", "resumed"):
            for model in self.run_case(case):
                self.assertEqual(model.handshakes, 1)
                self.assertEqual(model.closed_files, [])
                self.assertEqual([item["kind"] for item in model.objects.values()].count("ssl-context"), 1)

    def test_transport_configuration_failure_releases_imported_server_identity(self):
        for model in self.run_case("server-setup"):
            self.assertEqual(model.imports, 1)
            self.assertEqual(model.import_dictionary_reads, 2)
            self.assertEqual(model.closed_files, [81])
            self.assertNotIn("ssl-context", [item["kind"] for item in model.objects.values()])

    def test_der_fallback_and_invalid_second_pem_release_certificate_references(self):
        for case, expected in (("der", b"1\n"), ("pem-failure", b"true\n")):
            for model in self.run_case(case, expected):
                self.assertEqual(len(model.created_certificates), 1)
                self.assertEqual(model.closed_files, [81])


if __name__ == "__main__":
    unittest.main()
