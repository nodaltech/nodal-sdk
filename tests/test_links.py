"""Both ways of connecting to brain, and enrolling with the ghost.

Run with: python -m unittest discover tests
"""

import asyncio
import contextlib
import datetime as dt
import hashlib
import hmac
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

import grpc
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from nodal_sdk import Feeder, Mitigator, Reporter, component
from nodal_sdk.pb.cb.common.v1 import common_pb2
from nodal_sdk.pb.cb.components.v1 import (
    feeder_pb2_grpc,
    mitigator_pb2_grpc,
    reporter_pb2,
    reporter_pb2_grpc,
)

TOKEN = "secret"
EVENT = {"event_id": "e", "device": {"Internal": "aa:bb:cc:dd:ee:ff"}, "ts": 1.0}


class Root:
    """The ghost's CA."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pem = self.sign(self.key.public_key(), "root", ca=True)

    def sign(self, public_key, name: str, ca: bool = False) -> bytes:
        now = dt.datetime.now(dt.timezone.utc)
        cn = lambda n: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, n)])
        cert = (
            x509.CertificateBuilder()
            .subject_name(cn(name))
            .issuer_name(cn("root"))
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            .sign(self.key, hashes.SHA256())
        )
        return cert.public_bytes(serialization.Encoding.PEM)

    def issue(self, name: str):
        """A (key, certificate) pair."""
        key = ec.generate_private_key(ec.SECP256R1())
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        return pem, self.sign(key.public_key(), name)


class Ghost:
    """Enrolls anyone with the token, or answers `status`. Keeps what it was asked."""

    def __init__(self, root: Root):
        self.asked, self.status = [], 200
        ghost = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                ghost.asked.append(body)
                csr = x509.load_pem_x509_csr(body["csr"].encode())
                cert = root.sign(csr.public_key(), f"{body['name']}.{body['component_type']}").decode()
                ca = root.pem.decode()
                mac = hmac.new(TOKEN.encode(), f"{cert}\n{ca}".encode(), hashlib.sha256).hexdigest()
                self.send_response(ghost.status)
                self.end_headers()
                self.wfile.write(json.dumps({"certificate": cert, "ca": ca, "mac": mac}).encode())

            def log_message(self, *_):
                pass

        self.http = HTTPServer(("127.0.0.1", 0), Handler)
        self.uri = f"http://127.0.0.1:{self.http.server_port}/api/components/handshake"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def stop(self):
        self.http.shutdown()
        self.http.server_close()


class Brain(
    feeder_pb2_grpc.ReverseFeederServicer,
    reporter_pb2_grpc.ReverseReporterServicer,
    mitigator_pb2_grpc.ReverseMitigatorServicer,
):
    """The brain's side of the reverse services."""

    def __init__(self):
        self.got = asyncio.Queue()

    async def start(self, root: Root, port: int = 0, name: str = "brain.brain") -> int:
        self.server = grpc.aio.server()
        feeder_pb2_grpc.add_ReverseFeederServicer_to_server(self, self.server)
        reporter_pb2_grpc.add_ReverseReporterServicer_to_server(self, self.server)
        mitigator_pb2_grpc.add_ReverseMitigatorServicer_to_server(self, self.server)
        creds = grpc.ssl_server_credentials([root.issue(name)], root.pem, require_client_auth=True)
        port = self.server.add_secure_port(f"127.0.0.1:{port}", creds)
        await self.server.start()
        return port

    async def Feed(self, events, context):
        await context.send_initial_metadata(())
        async for event in events:
            self.got.put_nowait(event.event_id)
        return
        yield

    async def Report(self, _, context):
        yield reporter_pb2.ReporterMessage(case=common_pb2.Case(case_id="c"))
        await asyncio.Event().wait()

    async def Mitigate(self, done, context):
        yield common_pb2.Mitigation(
            mitigation_id="m",
            status=common_pb2.MITIGATION_STATUS_REQUESTED,
            targets=common_pb2.MitigationType(global_ip=common_pb2.GlobalIpTarget(ext_ip="1.2.3.4")),
        )
        async for m in done:
            self.got.put_nowait((m.mitigation_id, m.status))


async def until(check, seconds: float = 8.0):
    async with asyncio.timeout(seconds):
        while not check():
            await asyncio.sleep(0.02)


class Links(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(folder.name)

        self.root = Root()
        self.ghost = Ghost(self.root)
        self.addCleanup(self.ghost.stop)
        self.log = io.StringIO()
        output = contextlib.redirect_stdout(self.log)
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

        retry = mock.patch.object(component, "BRAIN_RETRY", 0.2)
        retry.start()
        self.addCleanup(retry.stop)

    async def register(self, c, port=None, **kwargs):
        if port is not None:
            kwargs["connect_brain_uri"] = f"https://127.0.0.1:{port}"
        await c.register(kwargs.pop("ip", None), self.ghost.uri, TOKEN, **kwargs)
        self.addAsyncCleanup(c.close, 0)

    async def test_each_type_dials_brain(self):
        brain = Brain()
        port = await brain.start(self.root)
        self.addAsyncCleanup(brain.server.stop, 0)

        feeder, reporter, mitigator = Feeder("f"), Reporter("r"), Mitigator("m")
        reporter.subscribe_cases()
        for c in (feeder, reporter, mitigator):
            await self.register(c, port)
            self.assertNotIn("ip", self.ghost.asked[-1])
            self.assertNotIn("port", self.ghost.asked[-1])

        await until(lambda: feeder._streams)
        feeder.send("event", EVENT)
        self.assertEqual(await asyncio.wait_for(brain.got.get(), 5), "e")

        cases = []

        async def on_case(case):
            cases.append(case["case_id"])

        while not cases:
            await reporter.handle(handle_case=on_case)
        self.assertEqual(cases, ["c"])

        async def enable(m):
            m.set_enabled()
            return m

        while brain.got.empty():
            await mitigator.handle(enable, enable)
        self.assertEqual(brain.got.get_nowait(), ("m", common_pb2.MITIGATION_STATUS_ENABLED))
        mitigator.db.close()

    async def test_reconnects_and_says_so(self):
        brain = Brain()
        port = await brain.start(self.root)
        feeder = Feeder("f")
        await self.register(feeder, port)
        await until(lambda: feeder._streams)

        await brain.server.stop(0)
        await until(lambda: "LOST BRAIN" in self.log.getvalue())
        await until(lambda: "CAN'T REACH BRAIN" in self.log.getvalue())
        feeder.send("event", EVENT)  # dropped, not an error

        port = await brain.start(self.root, port)
        await until(lambda: feeder._streams)
        feeder.send("event", {**EVENT, "event_id": "later"})
        self.assertEqual(await asyncio.wait_for(brain.got.get(), 5), "later")
        await brain.server.stop(0)

    async def test_one_connection_per_retry(self):
        attempts = 0

        async def hang_up(_, writer):
            nonlocal attempts
            attempts += 1
            writer.close()

        server = await asyncio.start_server(hang_up, "127.0.0.1", 0)
        self.addCleanup(server.close)
        component.BRAIN_RETRY = 30  # gRPC's own retries would come after a second
        for c in (Feeder("f"), Reporter("r")):
            await self.register(c, server.sockets[0].getsockname()[1])
        await until(lambda: self.log.getvalue().count("CAN'T REACH") == 2)
        await asyncio.sleep(3)
        self.assertEqual(attempts, 2)

    async def test_only_dials_brain(self):
        other = Brain()
        port = await other.start(self.root, name="f2.feeder")
        self.addAsyncCleanup(other.server.stop, 0)
        feeder = Feeder("f")
        await self.register(feeder, port)
        await until(lambda: "CAN'T REACH BRAIN" in self.log.getvalue())
        self.assertFalse(feeder._streams)

    async def test_only_serves_brain(self):
        for port, c, call in (
            (24711, Feeder("f", 24711), lambda ch: feeder_pb2_grpc.FeederStub(ch).Feed(iter(()))),
            (24712, Reporter("r", 24712), lambda ch: reporter_pb2_grpc.ReporterStub(ch).Report(iter(()))),
            (24713, Mitigator("m", 24713), lambda ch: mitigator_pb2_grpc.MitigatorStub(ch).Mitigate(iter(()))),
        ):
            await self.register(c, ip="127.0.0.1")
            role = c.component_type.lower()
            self.assertEqual((self.ghost.asked[-1]["ip"], self.ghost.asked[-1]["port"]), ("127.0.0.1", port))

            async def answer(caller):
                key, cert = self.root.issue(caller)
                creds = grpc.ssl_channel_credentials(self.root.pem, key, cert)
                options = [("grpc.ssl_target_name_override", f"{c.name}.{role}")]
                async with grpc.aio.secure_channel(f"127.0.0.1:{port}", creds, options) as channel:
                    stream = call(channel)
                    async for _ in stream:
                        pass
                    return await stream.code()

            with self.assertRaises(grpc.aio.AioRpcError) as refused:
                await answer("other.feeder")
            self.assertEqual(refused.exception.code(), grpc.StatusCode.PERMISSION_DENIED)
            # Whatever the brain is called.
            self.assertEqual(await answer("cortex.brain"), grpc.StatusCode.OK)
            if role == "mitigator":
                c.db.close()

    async def test_needs_an_address_or_brains(self):
        for c, ip in ((Feeder("f"), "127.0.0.1"), (Feeder("f", 1), None)):
            with self.assertRaises(ValueError):
                await self.register(c, ip=ip)
        self.assertEqual(self.ghost.asked, [])

    async def test_enrolls_on_every_start(self):
        await self.register(Feeder("f"), 1)
        key = Path("certs/f/component.key").read_text()
        await self.register(Feeder("f", 24714), ip="127.0.0.1")
        self.assertEqual([a.get("port") for a in self.ghost.asked], [None, 24714])
        self.assertEqual(Path("certs/f/component.key").read_text(), key)

        self.assertEqual(Path("certs/f/ca.crt").read_bytes(), self.root.pem)

        # The stored certificate is for when the ghost is away, not for when it refuses.
        self.ghost.status = 503
        await self.register(Feeder("f"), 1)
        self.assertIn("from an earlier handshake", self.log.getvalue())
        for status in (400, 401, 409):
            self.ghost.status = status
            with self.assertRaisesRegex(RuntimeError, str(status)):
                await self.register(Feeder("f"), 1)

    async def test_trusts_only_the_ghosts_ca(self):
        Path("other.crt").write_bytes(Root().pem)
        with self.assertRaisesRegex(RuntimeError, "other.crt"):
            await self.register(Feeder("f"), 1, ca_cert="other.crt")
        Path("ours.crt").write_bytes(self.root.pem)
        await self.register(Feeder("f"), 1, ca_cert="ours.crt")
        with self.assertRaises(FileNotFoundError):
            await self.register(Feeder("f"), 1, ca_cert="missing.crt")

        # One that doesn't know the token can't make us trust its CA.
        with mock.patch(f"{__name__}.TOKEN", "guess"):
            feeder = Feeder("g")
            with self.assertRaisesRegex(RuntimeError, "not trusting it"):
                await feeder.register(None, self.ghost.uri, "secret", connect_brain_uri="x:1")
        self.assertFalse(Path("certs/g/ca.crt").exists())


if __name__ == "__main__":
    unittest.main()
