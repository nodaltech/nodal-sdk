from nodal_sdk.pb.cb.common.v1 import common_pb2 as _common_pb2
from google.protobuf import empty_pb2 as _empty_pb2
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class ReporterMessage(_message.Message):
    __slots__ = ("event", "case")
    EVENT_FIELD_NUMBER: _ClassVar[int]
    CASE_FIELD_NUMBER: _ClassVar[int]
    event: _common_pb2.Event
    case: _common_pb2.Case
    def __init__(self, event: _Optional[_Union[_common_pb2.Event, _Mapping]] = ..., case: _Optional[_Union[_common_pb2.Case, _Mapping]] = ...) -> None: ...
