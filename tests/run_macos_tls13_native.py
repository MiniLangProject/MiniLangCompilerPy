#!/usr/bin/env python3
"""Real Apple-Silicon TLS 1.3 acceptance; never reports an emulated pass.

Python's ssl module provides the independent loopback peer. The openssl CLI
creates disposable test certificates only; neither is a MiniLang dependency.
No external network connection, keychain mutation or certificate installation.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import platform
import queue
import selectors
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]


def command(argv, *, cwd, timeout=60, env=None):
    result = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"exit {result.returncode}: {argv[0]}\n"
                           + (result.stdout + result.stderr).decode(errors="replace"))
    return result


def certificates(openssl, directory):
    (directory / "ca.cnf").write_text("[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=v3_ca\n"
        "[dn]\nCN=MiniLang temporary test CA\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n")
    command([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-config", "ca.cnf", "-keyout", "ca.key", "-out", "ca.pem"], cwd=directory)
    command([openssl, "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
             "-keyout", "server.key", "-out", "server.csr"], cwd=directory)
    (directory / "server.ext").write_text("basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n")
    command([openssl, "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
             "-CAcreateserial", "-days", "2", "-extfile", "server.ext", "-out", "server.pem"], cwd=directory)
    command([openssl, "x509", "-in", "server.pem", "-outform", "DER", "-out", "server.der"], cwd=directory)
    command([openssl, "pkcs12", "-export", "-in", "server.pem", "-inkey", "server.key", "-certfile", "ca.pem",
             "-out", "server.pfx", "-passout", "pass:minilang-test-only"], cwd=directory)
    command([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-config", "ca.cnf", "-subj", "/CN=Unrelated temporary CA", "-keyout", "wrong.key", "-out", "wrong.pem"], cwd=directory)
    return hashlib.sha256((directory / "server.der").read_bytes()).hexdigest()


def exact(peer, count):
    data = bytearray()
    while len(data) < count:
        block = peer.recv(count - len(data))
        if not block:
            raise RuntimeError("unexpected TLS EOF")
        data.extend(block)
    return bytes(data)


def client_gate(binary, directory, mode, pin):
    ready = queue.Queue()
    outcomes = queue.Queue()
    expected_error = mode in {"wrong-host", "wrong-ca", "wrong-pin", "untrusted", "timeout"}
    stop = threading.Event()

    def serve():
        try:
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listener.settimeout(15)
                ready.put(listener.getsockname()[1])
                raw, _ = listener.accept()
                with raw:
                    raw.settimeout(15)
                    if mode == "timeout":
                        stop.wait(3)
                        outcomes.put(None)
                        return
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
                    context.load_cert_chain(directory / "server.pem", directory / "server.key")
                    try:
                        with context.wrap_socket(raw, server_side=True) as peer:
                            if expected_error:
                                raise RuntimeError("verification-negative client completed its TLS handshake")
                            if peer.version() != "TLSv1.3" or exact(peer, 4) != b"ping":
                                raise RuntimeError("wrong TLS version or request")
                            peer.sendall(b"pong")
                            if exact(peer, 131072) != b"Z" * 131072:
                                raise RuntimeError("bulk data differs")
                            peer.sendall(b"bulk-ok")
                    except ssl.SSLError:
                        if not expected_error:
                            raise
                outcomes.put(None)
        except BaseException as error:
            outcomes.put(error)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    port = ready.get(timeout=15)
    ca = directory / ("wrong.pem" if mode == "wrong-ca" else "ca.pem")
    if mode == "wrong-pin":
        pin = "00" * 32
    start = time.monotonic()
    try:
        result = command([str(binary), mode, str(port), str(ca), pin], cwd=directory, timeout=25)
    finally:
        stop.set()
    if mode == "timeout" and not 0.1 <= time.monotonic() - start <= 5:
        raise RuntimeError("200 ms connection timeout completed outside the accepted timing range")
    marker = b"EXPECTED ERROR" if expected_error else b"TLS13 CLIENT PASS"
    if marker not in result.stdout:
        raise RuntimeError(f"missing result marker: {result.stdout!r}")
    thread.join(timeout=20)
    if thread.is_alive():
        raise RuntimeError("loopback peer did not terminate")
    error = outcomes.get(timeout=1)
    if error:
        raise error


def server_gate(binary, directory, old_version=False):
    env = dict(os.environ, MINILANG_TLS_TEST_PASSWORD="minilang-test-only")
    argv = [str(binary), str(directory / "server.pfx")]
    if old_version:
        argv.append("expect-error")
    process = subprocess.Popen(argv, cwd=directory, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            if not selector.select(15):
                raise RuntimeError("native listener did not report its port")
            line = process.stdout.readline()
        try:
            port = int(line)
        except ValueError:
            raise RuntimeError(f"invalid native listener output: {line!r}")
        context = ssl.create_default_context(cafile=str(directory / "ca.pem"))
        version = ssl.TLSVersion.TLSv1_2 if old_version else ssl.TLSVersion.TLSv1_3
        context.minimum_version = context.maximum_version = version
        with socket.create_connection(("127.0.0.1", port), timeout=15) as raw:
            try:
                with context.wrap_socket(raw, server_hostname="localhost") as peer:
                    if old_version:
                        raise RuntimeError("native TLS 1.3 listener accepted TLS 1.2")
                    if peer.version() != "TLSv1.3":
                        raise RuntimeError("native listener negotiated a lower TLS version")
                    peer.sendall(b"ping")
                    if exact(peer, 4) != b"pong":
                        raise RuntimeError("native server response differs")
                    peer.sendall(b"Z" * 131072)
                    if exact(peer, 7) != b"bulk-ok":
                        raise RuntimeError("native server bulk acknowledgement differs")
            except ssl.SSLError:
                if not old_version:
                    raise
        stdout, stderr = process.communicate(timeout=20)
        marker = b"EXPECTED ERROR" if old_version else b"TLS13 SERVER PASS"
        if process.returncode or marker not in stdout:
            raise RuntimeError(f"native server failed: {stdout!r} {stderr!r}")
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, help="native compiler or mlc_win64.py")
    parser.add_argument("--openssl", default=shutil.which("openssl"), help="certificate-fixture generator")
    args = parser.parse_args()
    if sys.platform != "darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        parser.error("requires a real Apple-Silicon Mac; emulation is not a native TLS pass")
    if int(platform.mac_ver()[0].split(".")[0]) < 15:
        parser.error("pin date validation and memory-only PKCS12 fixtures require macOS 15+")
    if not ssl.HAS_TLSv1_3:
        parser.error("this Python ssl build cannot provide the independent TLS 1.3 peer")
    if not args.openssl or not shutil.which("codesign"):
        parser.error("openssl certificate generation and codesign verification tools are required")
    compiler = Path(args.compiler).expanduser().resolve()
    if not compiler.is_file():
        parser.error("compiler does not exist")
    prefix = [sys.executable, str(compiler)] if compiler.suffix == ".py" else [str(compiler)]
    with tempfile.TemporaryDirectory(prefix="minilang-macos-tls13-") as temporary:
        directory = Path(temporary)
        pin = certificates(args.openssl, directory)
        binaries = {}
        for role in ("client", "server"):
            output = directory / role
            command(prefix + [str(ROOT / "tests" / f"macos_tls13_{role}.ml"), str(output),
                              "--target", "macos-arm64", "-I", str(ROOT)], cwd=directory, timeout=180)
            command(["codesign", "--verify", "--strict", str(output)], cwd=directory)
            binaries[role] = output
        for mode in ("ca", "pin", "wrong-host", "wrong-ca", "wrong-pin", "untrusted", "timeout"):
            client_gate(binaries["client"], directory, mode, pin)
            print(f"PASS native TLS client: {mode}", flush=True)
        for old_version in (False, True):
            server_gate(binaries["server"], directory, old_version)
            print("PASS native TLS server: " + ("reject TLS 1.2" if old_version else "TLS 1.3"), flush=True)
    print("PASS: 9 real macOS TLS acceptance cases", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.TimeoutExpired, queue.Empty) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        raise SystemExit(1)
