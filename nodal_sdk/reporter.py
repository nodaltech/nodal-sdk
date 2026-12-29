from typing import Awaitable, Callable, Set

import grpc
from google.protobuf.empty_pb2 import Empty

from nodal_sdk import convert
from nodal_sdk.component import Component, peer_name
from nodal_sdk.pb.cb.components.v1 import reporter_pb2_grpc
from nodal_sdk.types import Case, Event


class Reporter(Component):
    """Receives cases and/or events from brain.

    Nothing is delivered until you subscribe: call subscribe_cases(),
    subscribe_events() or subscribe_all() after register().
    """

    _subscribed: Set[str]

    def __init__(self, name: str, port: int | None = None):
        super().__init__(name, "Reporter", port)
        self._subscribed = set()

    def _add_service(self, server: grpc.aio.Server):
        reporter_pb2_grpc.add_ReporterServicer_to_server(_ReporterService(self), server)

    def _call(self, channel, outgoing):
        return reporter_pb2_grpc.ReverseReporterStub(channel).Report(Empty())

    def subscribe_cases(self):
        self._subscribed.add("case")

    def subscribe_events(self):
        self._subscribed.add("event")

    def subscribe_all(self):
        self._subscribed.update(("case", "event"))

    def _on_message(self, msg):
        kind = msg.WhichOneof("payload")
        if kind not in self._subscribed:
            return
        if kind == "case":
            self._deliver("case", convert.case_from_pb(msg.case))
        elif kind == "event":
            self._deliver("event", convert.event_from_pb(msg.event))

    async def handle(
        self,
        handle_case: Callable[[Case], Awaitable[None]] | None = None,
        handle_event: Callable[[Event], Awaitable[None]] | None = None,
    ):
        async for cmd, data in self.recv():
            match cmd:
                case "case":
                    if handle_case:
                        await handle_case(data)
                    break
                case "event":
                    if handle_event:
                        await handle_event(data)
                    break


class _ReporterService(reporter_pb2_grpc.ReporterServicer):
    """cb.components.v1.Reporter: brain streams cases/events in; we send nothing back."""

    def __init__(self, reporter: Reporter):
        self.reporter = reporter

    async def Report(self, request_iterator, context):
        await self.reporter._require_brain(context)
        who = peer_name(context)
        print(f"Brain {who} connected to Reporter '{self.reporter.name}'")
        try:
            async for msg in request_iterator:
                self.reporter._receive(msg)
        finally:
            print(f"Brain {who} disconnected from Reporter '{self.reporter.name}'")
