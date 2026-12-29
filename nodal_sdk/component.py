"""Base class for components: enrol with the ghost, then talk gRPC with brain over mutual TLS.

Either side can connect. Usually brain connects *into* the component (the
component is the gRPC server), so `register()` gets a certificate from the
ghost and starts listening on `port`. With `connect_brain_uri` the component
connects to brain instead, for when brain can't reach it. What they send each
other is the same. Subclasses add their service (Mitigator, Feeder, Reporter)
and translate between the SDK's dict types and protobuf.
"""

from __future__ import annotations

import asyncio
import threading
from typing import Any, AsyncGenerator, AsyncIterator, Set, Tuple

import grpc

from nodal_sdk import tls

# Messages queued per connected brain stream before new ones are dropped.
# A slow or stuck brain must not make the component buffer without bound.
STREAM_QUEUE_SIZE = 200

# Seconds between attempts to reach brain, and for it to answer one.
BRAIN_RETRY = 10.0
BRAIN_ANSWER = 10.0

# What brain's certificate says when we connect to it.
BRAIN_ROLE = "brain"
BRAIN_NAME = f"brain.{BRAIN_ROLE}"

# Cases can far exceed gRPC's 4MB default. Same limit as brain's.
_MAX_MESSAGE = ("grpc.max_receive_message_length", 512 * 1024 * 1024)

_CLIENT_OPTIONS = [
    _MAX_MESSAGE,
    ("grpc.ssl_target_name_override", BRAIN_NAME),
    ("grpc.keepalive_time_ms", 30_000),
    ("grpc.keepalive_timeout_ms", 10_000),
    # the stream is often quiet, and still has to notice that brain is gone
    ("grpc.http2.max_pings_without_data", 0),
]

_SERVER_OPTIONS = [
    _MAX_MESSAGE,
    # detect dead brain connections (replaces the zmq TCP keepalive settings)
    ("grpc.keepalive_time_ms", 30_000),
    ("grpc.keepalive_timeout_ms", 10_000),
    ("grpc.keepalive_permit_without_calls", 1),
    ("grpc.http2.min_ping_interval_without_data_ms", 10_000),
]


def peer_name(context: grpc.aio.ServicerContext) -> str:
    """Common name from the client certificate, falling back to the peer address."""
    try:
        cn = context.auth_context().get("x509_common_name")
        if cn:
            return f"{cn[0].decode('utf-8')} ({context.peer()})"
    except Exception:
        pass
    return context.peer()


def _is_brain(context: grpc.aio.ServicerContext) -> bool:
    """Whether the caller's certificate is brain's. TLS only established that the
    ghost signed it, which it does for every component."""
    names = context.auth_context().get("x509_subject_alternative_name", [])
    if len(names) != 1:
        return False
    _, _, role = names[0].decode("utf-8", "replace").partition(".")
    return role == BRAIN_ROLE


def _host_and_port(uri: str) -> str:
    """Brain's address without the scheme: it's always TLS."""
    address = uri.strip().split("://")[-1].split("/")[0]
    if not address:
        raise ValueError(f"connect_brain_uri {uri!r} has no host")
    has_port = address.rpartition(":")[2].isdigit() and not address.endswith("]")
    return address if has_port else f"{address}:443"


class Component:
    name: str
    component_type: str
    port: int | None
    server: grpc.aio.Server | None

    def __init__(self, name: str, component_type: str, port: int | None = None):
        self.name = name
        self.component_type = component_type
        self.port = port
        self.server = None
        self._inbox: asyncio.Queue[Tuple[str, Any]] = asyncio.Queue()
        self._streams: Set[asyncio.Queue] = set()
        self._warned_disconnected = False
        self._loop: asyncio.AbstractEventLoop | None = None
        self._loop_thread: int | None = None
        self._dialer: asyncio.Task | None = None

    # ---------- subclass hooks ----------

    def _add_service(self, server: grpc.aio.Server):
        raise NotImplementedError

    def _call(self, channel: grpc.aio.Channel, outgoing: AsyncIterator[Any]) -> Any:
        """Call this component's service on brain, for when we connect to it."""
        raise NotImplementedError

    def _on_message(self, msg: Any):
        """Handle a proto from brain. The default is for those that only carry keepalives."""

    def _encode(self, cmd: str, data: Any) -> Any | None:
        """Turn an outgoing (cmd, dict) into a proto, or None if this component doesn't send it."""
        return None

    # ---------- lifecycle ----------

    async def register(
        self,
        ip: str | None,
        handshake_uri: str,
        token: str,
        ca_cert: str | None = None,
        cert_dir: str = "certs",
        connect_brain_uri: str | None = None,
    ):
        """Get a certificate from the ghost, then listen for brain or connect to it.

        ip:                address brain will use to reach this component
        handshake_uri:     ghost URL, usually https://<ghost fqdn>/api/components/handshake
        token:             component token configured in the ghost
        ca_cert:           a file with the only CA to trust. By default it's the ghost's, which
                           comes with the certificate
        cert_dir:          where this component's key and certificate are kept
        connect_brain_uri: where brain listens, such as https://brain.example.com:3334. The
                           component then connects to it, keeps retrying in the background,
                           and doesn't use `ip` or its port
        """
        if connect_brain_uri:
            brain, address = _host_and_port(connect_brain_uri), None
        elif ip and self.port:
            brain, address = None, (ip, self.port)
        else:
            raise ValueError(
                f"{self.component_type} '{self.name}' needs an ip and a port for brain to reach it, "
                f"or connect_brain_uri to connect to brain itself"
            )

        self._loop = asyncio.get_running_loop()
        self._loop_thread = threading.get_ident()
        ident = await asyncio.to_thread(
            tls.load_or_enroll,
            name=self.name,
            component_type=self.component_type,
            address=address,
            token=token,
            handshake_url=handshake_uri,
            ca_path=ca_cert,
            cert_dir=cert_dir,
        )

        if brain is not None:
            self._dialer = asyncio.create_task(self._dial(brain, ident))
            return

        creds = grpc.ssl_server_credentials(
            [(ident.key_pem, ident.cert_pem)],
            root_certificates=ident.ca_pem,
            require_client_auth=True,
        )
        self.server = grpc.aio.server(options=_SERVER_OPTIONS)
        self._add_service(self.server)
        self.server.add_secure_port(f"[::]:{self.port}", creds)
        await self.server.start()
        print(f"{self.component_type} '{self.name}' listening for brain on port {self.port} (mTLS)")

    async def _dial(self, brain: str, ident: tls.Identity):
        """Keep a stream to brain open until close()."""
        me = f"{self.component_type} '{self.name}'"
        creds = grpc.ssl_channel_credentials(ident.ca_pem, ident.key_pem, ident.cert_pem)
        print(f"{me} connecting to brain at {brain} (mTLS)")

        last = None
        while True:
            connected = False
            try:
                async with grpc.aio.secure_channel(brain, creds, options=_CLIENT_OPTIONS) as channel:
                    async for _ in self._stream_to_brain(channel):
                        connected = True
                        print(f"{me} connected to brain at {brain}")
                why = "it closed the stream"
            except grpc.aio.AioRpcError as e:
                why = f"{e.code().name}: {e.details()}"
            except asyncio.TimeoutError:
                why = f"no answer within {BRAIN_ANSWER:.0f} seconds"
            except Exception as e:
                why = f"{type(e).__name__}: {e}"

            if connected:
                print(f"{me} LOST BRAIN at {brain}: {why}")
            elif why != last:
                print(f"{me} CAN'T REACH BRAIN at {brain}: {why}")
            if connected or why != last:
                print(f"{me} drops what it sends until then, and retries every {BRAIN_RETRY:.0f} seconds")
            last = None if connected else why
            await asyncio.sleep(BRAIN_RETRY)

    async def _stream_to_brain(self, channel: grpc.aio.Channel) -> AsyncGenerator[None, None]:
        """Run one stream that we opened. Yields once, when brain accepts it."""
        q: asyncio.Queue = asyncio.Queue(maxsize=STREAM_QUEUE_SIZE)

        async def outgoing():
            while (msg := await q.get()) is not None:
                yield msg

        call = self._call(channel, outgoing())
        try:
            await asyncio.wait_for(call.wait_for_connection(), BRAIN_ANSWER)
            self._streams.add(q)
            self._warned_disconnected = False
            yield
            async for msg in call:
                self._receive(msg)
        finally:
            self._streams.discard(q)
            call.cancel()
            # gRPC leaves outgoing() waiting when a call fails, and with it the
            # connection, which then retries forever. None ends it.
            while not q.empty():
                q.get_nowait()
            q.put_nowait(None)

    async def close(self, grace: float = 2.0):
        if self._dialer is not None:
            self._dialer.cancel()
            await asyncio.gather(self._dialer, return_exceptions=True)
            self._dialer = None
        if self.server is not None:
            await self.server.stop(grace)
            self.server = None

    # ---------- outbound ----------

    def send(self, cmd: str, data: Any):
        """Queue a message for every connected brain stream. Never blocks.

        Safe to call from any thread; delivery happens on the event loop that
        ran register().
        """
        try:
            msg = self._encode(cmd, data)
        except Exception as e:
            print(f"{self.component_type} '{self.name}' could not encode {cmd!r}: {e}")
            return
        if msg is None:
            return

        if self._loop is not None and threading.get_ident() != self._loop_thread:
            try:
                self._loop.call_soon_threadsafe(self._enqueue, cmd, msg)
            except RuntimeError:  # loop closed: shutting down
                pass
            return
        self._enqueue(cmd, msg)

    def _enqueue(self, cmd: str, msg: Any):
        if not self._streams:
            if not self._warned_disconnected:
                print(f"{self.component_type} '{self.name}' not connected to brain...")
                self._warned_disconnected = True
            return

        for q in self._streams:
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                print(f"{self.component_type} '{self.name}': brain not keeping up, dropped {cmd!r}")

    async def _serve_stream(
        self,
        request_iterator: AsyncIterator[Any],
        context: grpc.aio.ServicerContext,
    ) -> AsyncGenerator[Any, None]:
        """Run one bidirectional stream that brain opened.

        Requests from brain go to `_on_message`; messages passed to `send()` are
        yielded back to brain until it hangs up.
        """
        await self._require_brain(context)
        who = peer_name(context)
        print(f"Brain {who} connected to {self.component_type} '{self.name}'")
        q: asyncio.Queue = asyncio.Queue(maxsize=STREAM_QUEUE_SIZE)
        self._streams.add(q)
        self._warned_disconnected = False

        async def read():
            async for req in request_iterator:
                self._receive(req)

        reader = asyncio.ensure_future(read())
        try:
            while True:
                getter = asyncio.ensure_future(q.get())
                done, _ = await asyncio.wait({getter, reader}, return_when=asyncio.FIRST_COMPLETED)
                if getter in done:
                    yield getter.result()
                    continue
                getter.cancel()
                break  # brain closed its side (or the read failed)
            if not reader.cancelled() and reader.exception() is not None:
                print(f"Stream from brain {who} failed: {reader.exception()}")
        finally:
            self._streams.discard(q)
            reader.cancel()
            print(f"Brain {who} disconnected from {self.component_type} '{self.name}'")

    # ---------- inbound ----------

    async def _require_brain(self, context: grpc.aio.ServicerContext):
        if not _is_brain(context):
            print(f"{self.component_type} '{self.name}' refused {peer_name(context)}: not brain")
            await context.abort(grpc.StatusCode.PERMISSION_DENIED, "only brain may call this")

    def _receive(self, msg: Any):
        try:
            self._on_message(msg)
        except Exception as e:
            print(f"{self.component_type} '{self.name}' could not decode message from brain: {e}")

    def _deliver(self, cmd: str, data: Any):
        self._inbox.put_nowait((cmd, data))

    async def recv(self) -> AsyncGenerator[Tuple[str, Any], None]:
        """Yield (cmd, data) messages from brain: waits up to 100ms for the first, then drains."""
        try:
            item = await asyncio.wait_for(self._inbox.get(), 0.1)
        except asyncio.TimeoutError:
            return
        yield item
        while True:
            try:
                item = self._inbox.get_nowait()
            except asyncio.QueueEmpty:
                return
            yield item
