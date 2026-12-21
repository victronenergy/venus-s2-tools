#!/usr/bin/env python3
"""Interactive CLI for discovering and driving Victron S2 resource managers over D-Bus.

Features:
- scan D-Bus for Victron services that positively answer Discover on /S2/0/Rm
- connect to one selected RM
- handle S2 messaging asynchronously in a background receiver task
- auto-ack incoming messages with ReceptionStatus where appropriate
- answer invalid incoming messages with ReceptionStatus INVALID_DATA or INVALID_MESSAGE
- keep KeepAlive running asynchronously while connected
- choose control types
- for NOT_CONTROLABLE:
  - print incoming PowerMeasurement updates
  - offer to go back to control types
  - offer to disconnect and go back to service selection
- for OMBC:
  - show current OMBC.Status
  - show all reachable transitions from the current mode
  - highlight abnormal_condition_only transitions very clearly
  - instruct any mode ahead of time
  - offer to go back to control types
  - offer to disconnect and go back to service selection
- for PEBC:
  - show current PEBC.PowerConstraints (allowed limit ranges) and PEBC.EnergyConstraint
  - interactively build and send PEBC.Instruction power envelopes, now or ahead of time
  - flag limits that fall in abnormal_condition_only ranges and send abnormal_condition=True
  - offer to go back to control types
  - offer to disconnect and go back to service selection
- print the id of each instruction sent, and each InstructionStatusUpdate from the RM as it arrives
- for OMBC and PEBC, revoke an instruction sent earlier with RevokeObject
- print a RevokeObject from the RM, and drop the PEBC constraints it revokes
- when the RM sends a Disconnect signal, automatically return to the services list
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from s2python.common import (
    CommodityQuantity,
    ControlType,
    Duration,
    Handshake,
    HandshakeResponse,
    InstructionStatus,
    InstructionStatusUpdate,
    PowerMeasurement,
    ReceptionStatus,
    ReceptionStatusValues,
    ResourceManagerDetails,
    RevokableObjects,
    RevokeObject,
    SelectControlType,
    Transition,
)
from s2python.message import S2Message
from s2python.ombc import OMBCInstruction, OMBCOperationMode, OMBCStatus, OMBCSystemDescription
from s2python.pebc import (
    PEBCAllowedLimitRange,
    PEBCEnergyConstraint,
    PEBCInstruction,
    PEBCPowerConstraints,
    PEBCPowerEnvelope,
    PEBCPowerEnvelopeElement,
    PEBCPowerEnvelopeLimitType,
)
from s2python.s2_parser import S2Parser
from s2python.s2_validation_error import S2ValidationError
from s2python.version import S2_VERSION

S2_IFACE = "com.victronenergy.S2"
RM_PATH = "/S2/0/Rm"
DBUS_NAME = "org.freedesktop.DBus"
DBUS_PATH = "/org/freedesktop/DBus"
BUSITEM_IFACE = "com.victronenergy.BusItem"
DEFAULT_CLIENT_ID = "s2_cli"
DEFAULT_KEEPALIVE_S = 15
UNKNOWN_MESSAGE_ID = "00000000-0000-0000-0000-000000000000"
DEFAULT_PEBC_ENVELOPE_DURATION_S = 3600
MAX_PEBC_ENVELOPE_ELEMENTS = 288  # from the S2 schema


class S2CliError(RuntimeError):
    pass


class BackToServices(Exception):
    pass


@dataclass
class ServiceCandidate:
    service_name: str
    owner: str
    label: str


def load_dbus():
    try:
        from dbus_fast import BusType, Message, MessageType
        from dbus_fast.aio import MessageBus
        from dbus_fast.auth import AuthAnonymous
        return BusType, Message, MessageType, MessageBus, AuthAnonymous
    except ImportError:
        try:
            from dbus_next import BusType, Message, MessageType, AuthAnonymous
            from dbus_next.aio import MessageBus
            from dbus_next.auth import AuthAnonymous
            return BusType, Message, MessageType, MessageBus, AuthAnonymous
        except ImportError as exc:
            raise S2CliError(
                "Neither dbus-fast nor dbus-next is available. Install one of them on the target system."
            ) from exc


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_id(value: Any) -> str:
    if value is None:
        return ""
    if hasattr(value, "root"):
        return str(value.root)
    return str(value)


def enum_text(value: Any) -> str:
    return getattr(value, "value", str(value))


def model_to_pretty_json(value: Any) -> str:
    if hasattr(value, "to_json_dict"):
        return json.dumps(value.to_json_dict(), indent=2, sort_keys=True)
    if hasattr(value, "to_dict"):
        return json.dumps(value.to_dict(), indent=2, sort_keys=True, default=str)
    return json.dumps(value, indent=2, sort_keys=True, default=str)


def reception_text(reply: ReceptionStatus) -> str:
    detail = f" ({reply.diagnostic_label})" if reply.diagnostic_label else ""
    return f"{enum_text(reply.status)}{detail}"


def mode_label(mode: OMBCOperationMode) -> str:
    label = mode.diagnostic_label or normalize_id(mode.id)
    parts: list[str] = []
    for power_range in mode.power_ranges:
        quantity = enum_text(power_range.commodity_quantity)
        start = power_range.start_of_range
        end = power_range.end_of_range
        if start == end:
            parts.append(f"{quantity}={end}")
        else:
            parts.append(f"{quantity}={start}..{end}")
    suffix = f" [{' ; '.join(parts)}]" if parts else ""
    if getattr(mode, "abnormal_condition_only", False):
        suffix += " [MODE abnormal_condition_only=True]"
    return f"{label}{suffix}"


class S2Session:
    def __init__(
        self,
        bus: Any,
        message_cls: Any,
        message_type_cls: Any,
        service: ServiceCandidate,
        client_id: str,
        keepalive_s: int,
        verbose: bool = False,
    ):
        self.bus = bus
        self.Message = message_cls
        self.MessageType = message_type_cls
        self.service = service
        self.client_id = client_id
        self.keepalive_s = keepalive_s
        self.verbose = verbose
        self.parser = S2Parser()

        self.connected = False
        self._closed = False
        self._handler_installed = False
        self._message_handler = None
        self._match_rules: list[str] = []

        self._keepalive_task: Optional[asyncio.Task] = None
        self._receiver_task: Optional[asyncio.Task] = None

        self._raw_message_queue: asyncio.Queue[str] = asyncio.Queue()
        self._disconnect_queue: asyncio.Queue[str] = asyncio.Queue()
        self._reception_waiters: dict[str, asyncio.Future] = {}
        self._state_event = asyncio.Event()

        self.handshake: Optional[Handshake] = None
        self.rm_details: Optional[ResourceManagerDetails] = None
        self.active_control_type: Optional[ControlType] = None
        self.ombc_system_description: Optional[OMBCSystemDescription] = None
        self.ombc_status: Optional[OMBCStatus] = None
        self.power_measurement: Optional[PowerMeasurement] = None
        self.pebc_power_constraints: Optional[PEBCPowerConstraints] = None
        self.pebc_energy_constraint: Optional[PEBCEnergyConstraint] = None
        self.instructions: list[OMBCInstruction | PEBCInstruction] = []
        self.instruction_statuses: dict[str, InstructionStatus] = {}

        self._bootstrap_handshake_future: Optional[asyncio.Future] = None
        self._bootstrap_rm_details_future: Optional[asyncio.Future] = None
        self._disconnect_reason: Optional[str] = None

    async def __aenter__(self) -> "S2Session":
        self.install_handler()
        await self.add_signal_matches()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    def ensure_connected(self) -> None:
        if not self.connected:
            reason = f": {self._disconnect_reason}" if self._disconnect_reason else ""
            raise BackToServices(f"Disconnected{reason}")

    async def add_signal_matches(self) -> None:
        self._match_rules = [
            (
                "type='signal',"
                f"sender='{self.service.service_name}',"
                f"interface='{S2_IFACE}',"
                f"path='{RM_PATH}',"
                "member='Message'"
            ),
            (
                "type='signal',"
                f"sender='{self.service.service_name}',"
                f"interface='{S2_IFACE}',"
                f"path='{RM_PATH}',"
                "member='Disconnect'"
            ),
        ]

        for rule in self._match_rules:
            reply = await self.bus.call(
                self.Message(
                    destination=DBUS_NAME,
                    path=DBUS_PATH,
                    interface=DBUS_NAME,
                    member="AddMatch",
                    signature="s",
                    body=[rule],
                )
            )
            if reply.message_type == self.MessageType.ERROR:
                raise S2CliError(f"AddMatch failed for {rule}: {reply.error_name} {reply.body}")

    def install_handler(self) -> None:
        if self._handler_installed:
            return

        def handler(message: Any) -> bool:
            if message.message_type != self.MessageType.SIGNAL:
                return False
            if message.path != RM_PATH or message.interface != S2_IFACE:
                return False
            if message.sender not in {self.service.owner, self.service.service_name}:
                return False

            if self.verbose:
                print(
                    f"[signal] sender={message.sender} member={message.member} "
                    f"body={getattr(message, 'body', None)}"
                )

            if message.member == "Message":
                try:
                    client_id, raw_payload = message.body
                except Exception:
                    return False
                if client_id == self.client_id:
                    self._raw_message_queue.put_nowait(str(raw_payload))
                    return True
                return False

            if message.member == "Disconnect":
                try:
                    client_id, reason = message.body
                except Exception:
                    return False
                if client_id == self.client_id:
                    self._disconnect_queue.put_nowait(str(reason))
                    return True
                return False

            return False

        self._message_handler = handler
        self.bus.add_message_handler(handler)
        self._handler_installed = True

    async def remove_signal_matches(self) -> None:
        for rule in self._match_rules:
            try:
                reply = await self.bus.call(
                    self.Message(
                        destination=DBUS_NAME,
                        path=DBUS_PATH,
                        interface=DBUS_NAME,
                        member="RemoveMatch",
                        signature="s",
                        body=[rule],
                    )
                )
                if self.verbose and reply.message_type == self.MessageType.ERROR:
                    print(f"Warning: RemoveMatch failed for {rule}: {reply.error_name} {reply.body}", file=sys.stderr)
            except Exception:
                pass
        self._match_rules = []

    async def close(self) -> None:
        self._closed = True
        was_connected = self.connected

        if was_connected:
            try:
                await self.disconnect()
            except Exception:
                pass

        self.connected = False

        if self._keepalive_task is not None:
            self._keepalive_task.cancel()
            try:
                await self._keepalive_task
            except asyncio.CancelledError:
                pass
            self._keepalive_task = None

        if self._receiver_task is not None:
            self._receiver_task.cancel()
            try:
                await self._receiver_task
            except asyncio.CancelledError:
                pass
            self._receiver_task = None

        for waiter in self._reception_waiters.values():
            if not waiter.done():
                waiter.cancel()
        self._reception_waiters.clear()

        if self._handler_installed and self._message_handler is not None:
            try:
                self.bus.remove_message_handler(self._message_handler)
            except Exception:
                pass
            self._message_handler = None
            self._handler_installed = False

        await self.remove_signal_matches()

        self._clear_queues()

    def _clear_queue(self, q: asyncio.Queue) -> None:
        while True:
            try:
                q.get_nowait()
            except asyncio.QueueEmpty:
                break

    def _clear_queues(self) -> None:
        self._clear_queue(self._raw_message_queue)
        self._clear_queue(self._disconnect_queue)

    async def dbus_call(self, member: str, signature: str = "", body: Optional[list[Any]] = None) -> Any:
        reply = await self.bus.call(
            self.Message(
                destination=self.service.service_name,
                path=RM_PATH,
                interface=S2_IFACE,
                member=member,
                signature=signature,
                body=body or [],
            )
        )
        if reply.message_type == self.MessageType.ERROR:
            raise S2CliError(f"D-Bus error calling {member}: {reply.error_name} {reply.body}")
        return reply

    async def connect(self) -> None:
        self._clear_queues()

        reply = await self.dbus_call("Connect", "si", [self.client_id, self.keepalive_s])
        ok = bool(reply.body[0]) if reply.body else False
        if not ok:
            raise S2CliError("Connect returned False")

        self.connected = True
        self._closed = False
        self._disconnect_reason = None
        self._receiver_task = asyncio.create_task(self._receiver_loop(), name="s2_receiver")
        self._keepalive_task = asyncio.create_task(self._keepalive_loop(), name="s2_keepalive")

    async def disconnect(self) -> None:
        try:
            await self.dbus_call("Disconnect", "s", [self.client_id])
        finally:
            self.connected = False

    async def _end_session(self, exc: Exception) -> None:
        """End the session after a failure, and tell the RM."""
        self.connected = False
        self._disconnect_reason = str(exc)
        print(f"\nSession ended: {exc}", file=sys.stderr)
        self._fail_waiters(BackToServices(f"Disconnected: {exc}"))
        try:
            await self.disconnect()
        except Exception:
            pass  # the RM may be gone, as when its KeepAlive failed

    async def _keepalive_loop(self) -> None:
        try:
            while self.connected and not self._closed:
                await asyncio.sleep(self.keepalive_s)
                if not self.connected or self._closed:
                    break

                if self.verbose:
                    print(f"--> KeepAlive(client_id={self.client_id})")

                reply = await self.dbus_call("KeepAlive", "s", [self.client_id])
                ok = bool(reply.body[0]) if reply.body else False
                if not ok:
                    raise S2CliError("KeepAlive returned False")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            await self._end_session(exc)

    async def _next_transport_event(self) -> tuple[str, str]:
        disconnect_task = asyncio.create_task(self._disconnect_queue.get())
        message_task = asyncio.create_task(self._raw_message_queue.get())
        try:
            done, pending = await asyncio.wait(
                {disconnect_task, message_task},
                return_when=asyncio.FIRST_COMPLETED,
            )

            if disconnect_task in done:
                message_task.cancel()
                return ("disconnect", str(disconnect_task.result()))

            disconnect_task.cancel()
            return ("message", str(message_task.result()))
        finally:
            for task in (disconnect_task, message_task):
                if not task.done():
                    task.cancel()

    async def _receiver_loop(self) -> None:
        try:
            while self.connected and not self._closed:
                kind, payload = await self._next_transport_event()

                if kind == "disconnect":
                    self._disconnect_reason = payload
                    self.connected = False
                    self._state_event.set()
                    raise BackToServices(f"Peer disconnected: {payload}")

                if self.verbose:
                    print(f"<-- {payload}")

                try:
                    msg = self.parser.parse_as_any_message(payload)
                except Exception as exc:  # s2-python raises more than it documents, such as on "[]"
                    await self._answer_invalid(payload, exc)
                    continue

                await self._handle_incoming_message(msg)
        except asyncio.CancelledError:
            raise
        except BackToServices as exc:
            self._fail_waiters(exc)
        except Exception as exc:
            await self._end_session(exc)

    async def _answer_invalid(self, payload: str, exc: Exception) -> None:
        """Answer a message from the RM that doesn't parse or validate, as S2 says."""
        reason = str(exc.__cause__ or getattr(exc, "msg", exc))
        try:
            message = json.loads(payload)
        except json.JSONDecodeError:
            message = None
        if not isinstance(message, dict):
            message = {}
        message_type = str(message.get("message_type", "message"))
        error = S2CliError(f"Invalid {message_type} from the RM: {reason}")

        if message_type == "ReceptionStatus":
            print(f"\n{error}\n(not answered: S2 never answers a ReceptionStatus)")
            waiter = self._reception_waiters.pop(normalize_id(message.get("subject_message_id")), None)
            if waiter is not None and not waiter.done():
                waiter.set_exception(error)
            return

        try:
            reply = ReceptionStatus(
                subject_message_id=message.get("message_id"),
                status=ReceptionStatusValues.INVALID_MESSAGE,
                diagnostic_label=reason,
            )
        except S2ValidationError:  # no usable message_id
            reply = ReceptionStatus(
                subject_message_id=UNKNOWN_MESSAGE_ID,
                status=ReceptionStatusValues.INVALID_DATA,
                diagnostic_label=reason,
            )
        print(f"\n{error}\n(answered {enum_text(reply.status)})")
        await self.send_message(reply)

        # Without a valid Handshake or ResourceManagerDetails, the session can't start
        bootstrap = {
            "Handshake": self._bootstrap_handshake_future,
            "ResourceManagerDetails": self._bootstrap_rm_details_future,
        }.get(message_type)
        if bootstrap is not None and not bootstrap.done():
            bootstrap.set_exception(error)

    def _fail_waiters(self, exc: Exception) -> None:
        for waiter in self._reception_waiters.values():
            if not waiter.done():
                waiter.set_exception(exc)
        self._reception_waiters.clear()
        self._state_event.set()

        if self._bootstrap_handshake_future is not None and not self._bootstrap_handshake_future.done():
            self._bootstrap_handshake_future.set_exception(exc)
        if self._bootstrap_rm_details_future is not None and not self._bootstrap_rm_details_future.done():
            self._bootstrap_rm_details_future.set_exception(exc)

    async def _handle_incoming_message(self, message: S2Message) -> None:
        if isinstance(message, Handshake):
            self.handshake = message
            if self._bootstrap_handshake_future is not None and not self._bootstrap_handshake_future.done():
                self._bootstrap_handshake_future.set_result(message)

        elif isinstance(message, ResourceManagerDetails):
            self.rm_details = message
            if self._bootstrap_rm_details_future is not None and not self._bootstrap_rm_details_future.done():
                self._bootstrap_rm_details_future.set_result(message)

        elif isinstance(message, OMBCSystemDescription):
            self.ombc_system_description = message

        elif isinstance(message, OMBCStatus):
            self.ombc_status = message

        elif isinstance(message, PowerMeasurement):
            self.power_measurement = message

        elif isinstance(message, PEBCPowerConstraints):
            self.pebc_power_constraints = message

        elif isinstance(message, PEBCEnergyConstraint):
            self.pebc_energy_constraint = message

        elif isinstance(message, InstructionStatusUpdate):
            instruction_id = normalize_id(message.instruction_id)
            self.instruction_statuses[instruction_id] = message.status_type
            print(f"\nInstruction {instruction_id}: {enum_text(message.status_type)}")

        elif isinstance(message, RevokeObject):
            self._drop_revoked(message)

        elif isinstance(message, ReceptionStatus):
            key = normalize_id(message.subject_message_id)
            waiter = self._reception_waiters.pop(key, None)
            if waiter is not None and not waiter.done():
                waiter.set_result(message)

        self._state_event.set()

        if self._should_auto_ack(message):
            await self.send_reception(ReceptionStatusValues.OK, message)

    def _drop_revoked(self, revoke: RevokeObject) -> None:
        object_id = normalize_id(revoke.object_id)
        print(f"\nThe RM revoked {enum_text(revoke.object_type)} {object_id}")
        for name in ("pebc_power_constraints", "pebc_energy_constraint"):
            revocable = getattr(self, name)
            if revocable is not None and normalize_id(revocable.id) == object_id:
                setattr(self, name, None)

    def _should_auto_ack(self, message: S2Message) -> bool:
        if isinstance(message, ReceptionStatus):
            return False
        if not hasattr(message, "to_dict"):
            return False
        try:
            d = message.to_dict()
        except Exception:
            return False
        if d.get("message_type") == "ReceptionStatus":
            return False
        return bool(d.get("message_id"))

    async def send_message(self, message_obj: S2Message, wait_for_reception: bool = False) -> Optional[ReceptionStatus]:
        self.ensure_connected()

        payload = message_obj.to_json()
        key: Optional[str] = None
        waiter: Optional[asyncio.Future] = None

        if hasattr(message_obj, "to_dict"):
            message_id = message_obj.to_dict().get("message_id")
            if wait_for_reception and message_id is not None:
                key = normalize_id(message_id)
                waiter = asyncio.get_running_loop().create_future()
                self._reception_waiters[key] = waiter

        if self.verbose:
            print(f"--> {type(message_obj).__name__}: {payload}")

        try:
            await self.dbus_call("Message", "ss", [self.client_id, payload])
            if waiter is not None:
                try:
                    return await asyncio.wait_for(waiter, timeout=10)
                except asyncio.TimeoutError:
                    raise S2CliError(f"No ReceptionStatus for {message_obj.message_type} within 10 s") from None
            return None
        finally:
            if key is not None:
                existing = self._reception_waiters.get(key)
                if existing is waiter:
                    self._reception_waiters.pop(key, None)

    async def send_reception(
        self,
        status: ReceptionStatusValues,
        src: Any,
        diagnostic_label: Optional[str] = None,
    ) -> None:
        if hasattr(src, "to_dict"):
            d = src.to_dict()
            if d.get("message_type") == "ReceptionStatus":
                return
            subject_message_id = normalize_id(d.get("message_id"))
        else:
            subject_message_id = normalize_id(src)

        if not subject_message_id or not self.connected:
            return

        await self.send_message(
            ReceptionStatus(
                subject_message_id=subject_message_id,
                status=status,
                diagnostic_label=diagnostic_label,
            ),
            wait_for_reception=False,
        )

    async def bootstrap(self) -> None:
        loop = asyncio.get_running_loop()
        self._bootstrap_handshake_future = loop.create_future()
        self._bootstrap_rm_details_future = loop.create_future()

        try:
            handshake = await asyncio.wait_for(self._bootstrap_handshake_future, timeout=60)
            versions = [str(v) for v in handshake.supported_protocol_versions]
            if S2_VERSION not in versions:
                raise S2CliError(
                    f"RM offered protocol versions {versions}; this CLI expects {S2_VERSION}."
                )

            await self.send_message(
                HandshakeResponse(
                    message_id=uuid.uuid4(),
                    selected_protocol_version=S2_VERSION,
                ),
                wait_for_reception=False,
            )

            await asyncio.wait_for(self._bootstrap_rm_details_future, timeout=60)
        finally:
            self._bootstrap_handshake_future = None
            self._bootstrap_rm_details_future = None

    async def wait_for_state(self, timeout: float = 15.0) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout

        while True:
            self.ensure_connected()

            need_sd = (
                self.active_control_type == ControlType.OPERATION_MODE_BASED_CONTROL
                and self.ombc_system_description is None
            )
            need_status = (
                self.active_control_type == ControlType.OPERATION_MODE_BASED_CONTROL
                and self.ombc_status is None
            )

            need_pebc_constraints = (
                self.active_control_type == ControlType.POWER_ENVELOPE_BASED_CONTROL
                and self.pebc_power_constraints is None
            )

            if not need_sd and not need_status and not need_pebc_constraints:
                return

            remaining = deadline - loop.time()
            if remaining <= 0:
                raise asyncio.TimeoutError()

            self._state_event.clear()
            await asyncio.wait_for(self._state_event.wait(), timeout=remaining)

    async def drain_unsolicited(self, timeout: float = 0.05) -> None:
        self.ensure_connected()
        await asyncio.sleep(timeout)
        self.ensure_connected()

    async def select_control_type(self, control_type: ControlType) -> ReceptionStatus:
        if control_type == ControlType.OPERATION_MODE_BASED_CONTROL:
            self.ombc_system_description = None
            self.ombc_status = None
            self._state_event.set()
        elif control_type == ControlType.POWER_ENVELOPE_BASED_CONTROL:
            self.pebc_power_constraints = None
            self.pebc_energy_constraint = None
            self._state_event.set()

        reply = await self.send_message(
            SelectControlType(
                message_id=uuid.uuid4(),
                control_type=control_type,
            ),
            wait_for_reception=True,
        )

        if reply is None:
            raise S2CliError("No ReceptionStatus returned for SelectControlType.")
        if reply.status != ReceptionStatusValues.OK:
            detail = f": {reply.diagnostic_label}" if reply.diagnostic_label else ""
            raise S2CliError(f"SelectControlType was rejected with {enum_text(reply.status)}{detail}")

        self.active_control_type = control_type
        return reply

    async def send_instruction(self, instruction: OMBCInstruction | PEBCInstruction) -> ReceptionStatus:
        self.instructions.append(instruction)
        reply = await self.send_message(instruction, wait_for_reception=True)
        print(f"Instruction {normalize_id(instruction.id)}: reception status {reception_text(reply)}")
        return reply

    async def revoke_instruction(self, instruction: OMBCInstruction | PEBCInstruction) -> ReceptionStatus:
        return await self.send_message(
            RevokeObject(
                message_id=uuid.uuid4(),
                object_type=RevokableObjects(instruction.message_type),
                object_id=instruction.id,
            ),
            wait_for_reception=True,
        )

    async def send_ombc_instruction(
        self,
        operation_mode: OMBCOperationMode,
        abnormal_condition: bool,
        delay_s: float = 0,
        factor: float = 1.0,
    ) -> ReceptionStatus:
        return await self.send_instruction(
            OMBCInstruction(
                message_id=uuid.uuid4(),
                id=uuid.uuid4(),
                execution_time=utc_now() + timedelta(seconds=delay_s),
                operation_mode_factor=factor,
                operation_mode_id=normalize_id(operation_mode.id),
                abnormal_condition=abnormal_condition,
            )
        )

    async def send_pebc_instruction(
        self,
        power_envelopes: list[PEBCPowerEnvelope],
        abnormal_condition: bool,
        delay_s: float = 0,
    ) -> ReceptionStatus:
        return await self.send_instruction(
            PEBCInstruction(
                message_id=uuid.uuid4(),
                id=uuid.uuid4(),
                execution_time=utc_now() + timedelta(seconds=delay_s),
                abnormal_condition=abnormal_condition,
                power_constraints_id=normalize_id(self.pebc_power_constraints.id),
                power_envelopes=power_envelopes,
            )
        )

    async def wait_for_ombc_status_change(self, previous_active_mode_id: str, timeout: float = 3.0) -> bool:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout

        while True:
            self.ensure_connected()

            current_active_mode_id = (
                normalize_id(self.ombc_status.active_operation_mode_id)
                if self.ombc_status is not None
                else ""
            )
            if current_active_mode_id and current_active_mode_id != previous_active_mode_id:
                return True

            remaining = deadline - loop.time()
            if remaining <= 0:
                return False

            self._state_event.clear()
            try:
                await asyncio.wait_for(self._state_event.wait(), timeout=remaining)
            except asyncio.TimeoutError:
                return False


async def list_bus_names(bus: Any, message_cls: Any, message_type_cls: Any) -> list[str]:
    reply = await bus.call(
        message_cls(
            destination=DBUS_NAME,
            path=DBUS_PATH,
            interface=DBUS_NAME,
            member="ListNames",
        )
    )
    if reply.message_type == message_type_cls.ERROR:
        raise S2CliError(f"ListNames failed: {reply.error_name} {reply.body}")
    return list(reply.body[0])


async def get_name_owner(bus: Any, message_cls: Any, message_type_cls: Any, service_name: str) -> str:
    reply = await bus.call(
        message_cls(
            destination=DBUS_NAME,
            path=DBUS_PATH,
            interface=DBUS_NAME,
            member="GetNameOwner",
            signature="s",
            body=[service_name],
        )
    )
    if reply.message_type == message_type_cls.ERROR:
        raise S2CliError(f"GetNameOwner({service_name}) failed: {reply.error_name} {reply.body}")
    return str(reply.body[0])


async def try_discover(
    bus: Any,
    message_cls: Any,
    message_type_cls: Any,
    service_name: str,
) -> bool:
    reply = await bus.call(
        message_cls(
            destination=service_name,
            path=RM_PATH,
            interface=S2_IFACE,
            member="Discover",
            signature="",
            body=[],
        )
    )

    if reply.message_type != message_type_cls.METHOD_RETURN:
        raise S2CliError(f"Discover failed on {service_name}")
    if not reply.body:
        raise S2CliError(f"Discover returned empty body on {service_name}")

    return reply.body[0] is True


async def read_bus_item_value(
    bus: Any,
    message_cls: Any,
    message_type_cls: Any,
    service_name: str,
    path: str,
) -> Optional[Any]:
    reply = await bus.call(
        message_cls(
            destination=service_name,
            path=path,
            interface=BUSITEM_IFACE,
            member="GetValue",
        )
    )
    if reply.message_type == message_type_cls.ERROR or not reply.body:
        return None
    value = reply.body[0]
    return getattr(value, "value", value)


async def read_bus_item_text(
    bus: Any,
    message_cls: Any,
    message_type_cls: Any,
    service_name: str,
    path: str,
) -> Optional[str]:
    for iface in [BUSITEM_IFACE, S2_IFACE]:
        try:
            reply = await bus.call(
                message_cls(
                    destination=service_name,
                    path=path,
                    interface=iface,
                    member="GetText",
                    signature="",
                    body=[],
                )
            )
        except Exception:
            continue

        if reply.message_type == message_type_cls.ERROR:
            continue
        if not reply.body:
            return None

        value = reply.body[0]
        return value if isinstance(value, str) else str(value)

    return None


async def build_candidate(
    bus: Any,
    message_cls: Any,
    message_type_cls: Any,
    service_name: str,
) -> Optional[ServiceCandidate]:
    try:
        discovered = await try_discover(bus, message_cls, message_type_cls, service_name)
    except Exception:
        return None

    if not discovered:
        return None

    owner = await get_name_owner(bus, message_cls, message_type_cls, service_name)

    label_parts = [service_name]
    status_text = await read_bus_item_text(bus, message_cls, message_type_cls, service_name, RM_PATH)
    custom_name = await read_bus_item_value(bus, message_cls, message_type_cls, service_name, "/CustomName")
    product_name = await read_bus_item_value(bus, message_cls, message_type_cls, service_name, "/ProductName")
    device_instance = await read_bus_item_value(bus, message_cls, message_type_cls, service_name, "/DeviceInstance")

    label_parts.append(f"text='{status_text}'")
    human_name = custom_name or product_name
    if human_name:
        label_parts.append(f"name='{human_name}'")
    if device_instance is not None:
        label_parts.append(f"instance={device_instance}")

    return ServiceCandidate(
        service_name=service_name,
        owner=owner,
        label=" | ".join(label_parts),
    )


async def scan_s2_services(
    bus: Any,
    message_cls: Any,
    message_type_cls: Any,
    prefix: Optional[str] = None,
) -> list[ServiceCandidate]:
    names = await list_bus_names(bus, message_cls, message_type_cls)
    candidates = [name for name in names if name.startswith("com.victronenergy.")]
    if prefix:
        candidates = [name for name in candidates if prefix.lower() in name.lower()]

    results: list[ServiceCandidate] = []
    for name in candidates:
        try:
            candidate = await build_candidate(bus, message_cls, message_type_cls, name)
        except Exception:
            candidate = None
        if candidate is not None:
            results.append(candidate)

    results.sort(key=lambda item: item.service_name)
    return results


def available_control_types(details: Optional[ResourceManagerDetails]) -> list[ControlType]:
    if details is None:
        return []
    return list(details.available_control_types)


def current_ombc_mode(
    sd: Optional[OMBCSystemDescription],
    status: Optional[OMBCStatus],
) -> Optional[OMBCOperationMode]:
    if sd is None or status is None:
        return None
    active_id = normalize_id(status.active_operation_mode_id)
    for mode in sd.operation_modes:
        if normalize_id(mode.id) == active_id:
            return mode
    return None


def reachable_transitions(
    sd: Optional[OMBCSystemDescription],
    status: Optional[OMBCStatus],
) -> list[tuple[OMBCOperationMode, Transition]]:
    current = current_ombc_mode(sd, status)
    if sd is None or current is None:
        return []

    transitions: list[tuple[OMBCOperationMode, Transition]] = []
    current_id = normalize_id(current.id)
    by_id = {normalize_id(mode.id): mode for mode in sd.operation_modes}
    for transition in sd.transitions:
        if normalize_id(transition.from_) != current_id:
            continue
        target = by_id.get(normalize_id(transition.to))
        if target is not None:
            transitions.append((target, transition))
    return transitions


PebcRanges = dict[CommodityQuantity, dict[PEBCPowerEnvelopeLimitType, list[PEBCAllowedLimitRange]]]


def pebc_limit_ranges(pc: PEBCPowerConstraints) -> PebcRanges:
    """Group allowed limit ranges by commodity quantity and limit type, keeping RM order."""
    grouped: PebcRanges = {}
    for limit_range in pc.allowed_limit_ranges:
        by_type = grouped.setdefault(
            limit_range.commodity_quantity,
            {PEBCPowerEnvelopeLimitType.UPPER_LIMIT: [], PEBCPowerEnvelopeLimitType.LOWER_LIMIT: []},
        )
        by_type[limit_range.limit_type].append(limit_range)
    return grouped


def range_bounds(limit_range: PEBCAllowedLimitRange) -> tuple[float, float]:
    # Producers may report e.g. start=0, end=-2000, so normalise to (min, max).
    start = limit_range.range_boundary.start_of_range
    end = limit_range.range_boundary.end_of_range
    return (min(start, end), max(start, end))


def limit_range_label(limit_range: PEBCAllowedLimitRange) -> str:
    start = limit_range.range_boundary.start_of_range
    end = limit_range.range_boundary.end_of_range
    text = f"{start}" if start == end else f"{start}..{end}"
    if limit_range.abnormal_condition_only:
        text += " [abnormal_condition_only=True]"
    return text


def default_pebc_limit(ranges: list[PEBCAllowedLimitRange], limit_type: PEBCPowerEnvelopeLimitType) -> float:
    """Widest value within the normal (non-abnormal) ranges, i.e. the least restrictive limit."""
    candidates = [r for r in ranges if not r.abnormal_condition_only] or ranges
    if not candidates:
        return 0.0
    if limit_type == PEBCPowerEnvelopeLimitType.UPPER_LIMIT:
        return max(range_bounds(r)[1] for r in candidates)
    return min(range_bounds(r)[0] for r in candidates)


def print_pebc_instruction_summary(session: S2Session, instruction: PEBCInstruction) -> None:
    result = enum_text(session.instruction_statuses.get(normalize_id(instruction.id), "no status yet"))
    abnormal = " [abnormal_condition=True]" if instruction.abnormal_condition else ""
    print(f"Last PEBC.Instruction: execution_time {instruction.execution_time.isoformat()} -> {result}{abnormal}")
    for envelope in instruction.power_envelopes:
        print(f"  {enum_text(envelope.commodity_quantity)}:")
        for idx, element in enumerate(envelope.power_envelope_elements, start=1):
            print(
                f"    {idx}. lower={element.lower_limit} upper={element.upper_limit} "
                f"for {element.duration.root / 1000:g} s"
            )


def print_pebc_constraints(session: S2Session) -> None:
    pc = session.pebc_power_constraints
    if pc is None:
        print("PEBC.PowerConstraints: <none>")
    else:
        valid_until = pc.valid_until.isoformat() if pc.valid_until else "<open-ended>"
        print("PEBC.PowerConstraints:")
        print(f"  id: {normalize_id(pc.id)}")
        print(f"  valid: {pc.valid_from.isoformat()} -> {valid_until}")
        print(f"  consequence_type: {enum_text(pc.consequence_type)}")
        for quantity, by_type in pebc_limit_ranges(pc).items():
            print(f"  {enum_text(quantity)}:")
            for limit_type in (PEBCPowerEnvelopeLimitType.UPPER_LIMIT, PEBCPowerEnvelopeLimitType.LOWER_LIMIT):
                labels = ", ".join(limit_range_label(r) for r in by_type[limit_type]) or "<none>"
                print(f"    {enum_text(limit_type)}: {labels}")

    ec = session.pebc_energy_constraint
    if ec is not None:
        print("PEBC.EnergyConstraint:")
        print(f"  valid: {ec.valid_from.isoformat()} -> {ec.valid_until.isoformat()}")
        print(
            f"  {enum_text(ec.commodity_quantity)} average power: "
            f"lower={ec.lower_average_power} upper={ec.upper_average_power}"
        )


def print_power_measurement(session: S2Session) -> None:
    pm = session.power_measurement
    if pm is None:
        print("Latest PowerMeasurement: <none>")
        return
    print("Latest PowerMeasurement:")
    print(model_to_pretty_json(pm))


def print_status(session: S2Session) -> None:
    print("\n=== Session state ===")
    print(f"Service: {session.service.service_name}")
    if session.rm_details is not None:
        print(f"RM name: {session.rm_details.name}")
        offered = ", ".join(enum_text(ct) for ct in session.rm_details.available_control_types) or "<none>"
        print(f"Available control types: {offered}")
    print(f"Active control type: {enum_text(session.active_control_type) if session.active_control_type else '<none>'}")

    if session.active_control_type == ControlType.NOT_CONTROLABLE:
        print_power_measurement(session)

    if session.active_control_type == ControlType.OPERATION_MODE_BASED_CONTROL:
        active = current_ombc_mode(session.ombc_system_description, session.ombc_status)
        print(f"Active OMBC mode: {mode_label(active) if active else '<not yet reported>'}")
        if session.ombc_status is not None:
            print("Latest OMBC.Status:")
            print(model_to_pretty_json(session.ombc_status))

    if session.active_control_type == ControlType.POWER_ENVELOPE_BASED_CONTROL:
        print_pebc_constraints(session)
        last_pebc = next((i for i in reversed(session.instructions) if isinstance(i, PEBCInstruction)), None)
        if last_pebc is not None:
            print_pebc_instruction_summary(session, last_pebc)
        print_power_measurement(session)
        if session.verbose and session.pebc_power_constraints is not None:
            print("Latest PEBC.PowerConstraints (raw):")
            print(model_to_pretty_json(session.pebc_power_constraints))


async def async_input(prompt: str) -> str:
    return await asyncio.to_thread(input, prompt)


async def prompt_choice(prompt: str, options: list[str], allow_quit: bool = True) -> int:
    while True:
        print(prompt)
        for idx, option in enumerate(options, start=1):
            print(f"  {idx}. {option}")
        if allow_quit:
            print("  q. Quit")

        choice = (await async_input("> ")).strip().lower()

        if allow_quit and choice in {"q", "quit", "exit"}:
            raise KeyboardInterrupt()

        if choice.isdigit():
            index = int(choice) - 1
            if 0 <= index < len(options):
                return index

        print("Invalid selection. Try again.\n")


def print_ombc_model(session: S2Session) -> None:
    sd = session.ombc_system_description
    if sd is None:
        print("OMBC.SystemDescription: <none>")
        return

    print("\n=== OMBC System Description ===")

    print("\nOperation modes:")
    if not sd.operation_modes:
        print("  <none>")
    else:
        active = current_ombc_mode(session.ombc_system_description, session.ombc_status)
        active_id = normalize_id(active.id) if active else None

        for mode in sd.operation_modes:
            marker = "*" if normalize_id(mode.id) == active_id else " "
            print(f" {marker} {normalize_id(mode.id)}")
            print(f"     {mode_label(mode)}")

    if session.verbose:
        print("\nTransitions:")
        if not sd.transitions:
            print("  <none>")
        else:
            by_id = {normalize_id(mode.id): mode for mode in sd.operation_modes}

            for tr in sd.transitions:
                from_id = normalize_id(tr.from_)
                to_id = normalize_id(tr.to)
                from_mode = by_id.get(from_id)
                to_mode = by_id.get(to_id)

                from_label = mode_label(from_mode) if from_mode else from_id
                to_label = mode_label(to_mode) if to_mode else to_id

                extra: list[str] = []
                if getattr(tr, "abnormal_condition_only", False):
                    extra.append("abnormal_condition_only=True")
                if getattr(tr, "start_timers", None):
                    extra.append("start_timers=" + ",".join(normalize_id(x) for x in tr.start_timers))
                if getattr(tr, "blocking_timers", None):
                    extra.append("blocking_timers=" + ",".join(normalize_id(x) for x in tr.blocking_timers))

                duration = getattr(tr, "transition_duration", None)
                if duration is not None:
                    duration_text = getattr(duration, "root", duration)
                    extra.append(f"transition_duration={duration_text}")

                suffix = f" [{' | '.join(extra)}]" if extra else ""
                print(f"  {normalize_id(tr.id)}: {from_label} -> {to_label}{suffix}")

        print("\nTimers:")
        timers = getattr(sd, "timers", None)
        if not timers:
            print("  <none>")
        else:
            for timer in timers:
                print(f"  {model_to_pretty_json(timer)}")


async def ombc_menu(session: S2Session) -> None:
    try:
        await session.wait_for_state(timeout=15)
    except asyncio.TimeoutError:
        print("Timed out waiting for OMBC.SystemDescription / OMBC.Status.")
        return

    print_ombc_model(session)

    first_iteration = True

    while True:
        await session.drain_unsolicited()

        if first_iteration:
            first_iteration = False
        else:
            print_status(session)

        options: list[str] = ["Refresh"]
        actions: list[tuple[str, Optional[tuple[OMBCOperationMode, Transition]]]] = [("refresh", None)]

        for mode, transition in reachable_transitions(session.ombc_system_description, session.ombc_status):
            abnormal = bool(transition.abnormal_condition_only)
            warnings: list[str] = []
            if abnormal:
                warnings.append("REQUIRES abnormal_condition=True")
            if getattr(mode, "abnormal_condition_only", False):
                warnings.append("target mode has abnormal_condition_only=True")
            if transition.blocking_timers:
                warnings.append(
                    "blocking_timers=" + ",".join(normalize_id(item) for item in transition.blocking_timers)
                )

            extra = f" [{' | '.join(warnings)}]" if warnings else ""
            options.append(
                ("ABNORMAL: " if abnormal else "") +
                f"{mode_label(mode)}" +
                (f" via transition {normalize_id(transition.id)}{extra}" if session.verbose else "")
            )
            actions.append(("transition", (mode, transition)))

        options.append("Set the factor of the active mode")
        actions.append(("factor", None))

        options.append("Instruct a mode ahead of time")
        actions.append(("ahead", None))

        options.append("Revoke an instruction")
        actions.append(("revoke", None))

        options.append("Back to control types")
        actions.append(("back", None))

        options.append("Disconnect and go back to services")
        actions.append(("disconnect", None))

        index = await prompt_choice("\nChoose a target OMBC transition:", options, allow_quit=True)
        action, payload = actions[index]

        if action == "refresh":
            print_status(session)
            continue

        if action == "revoke":
            await prompt_revoke(session)
            continue

        if action == "back":
            return

        if action == "disconnect":
            await session.disconnect()
            raise BackToServices()

        if action == "factor":
            mode = current_ombc_mode(session.ombc_system_description, session.ombc_status)
            if mode is None:
                print("No active operation mode known.")
                continue
            abnormal = False
            delay_s = 0
        elif action == "ahead":
            # Any mode: which transition leads to it depends on the mode at execution time
            modes = session.ombc_system_description.operation_modes
            index = await prompt_choice("\nChoose the mode:", [mode_label(m) for m in modes] + ["Back"])
            if index == len(modes):
                continue
            mode = modes[index]
            abnormal = mode.abnormal_condition_only
            try:
                delay_s = await prompt_number("Seconds from now to execute", 60)
            except PromptCancelled:
                print("Cancelled, nothing sent.")
                continue
        else:
            mode, transition = payload
            abnormal = bool(transition.abnormal_condition_only)
            delay_s = 0

        if abnormal:
            print("\n*** WARNING ***")
            print("This transition or mode has abnormal_condition_only=True.")
            print("The CLI will therefore send OMBC.Instruction with abnormal_condition=True.")
            print("****************\n")

        factor = 1.0
        if any(r.start_of_range != r.end_of_range for r in mode.power_ranges):
            try:
                factor = await prompt_number("Operation mode factor, 0 = start of the range, 1 = end", 1.0)
            except PromptCancelled:
                print("Cancelled, nothing sent.")
                continue
            if not 0 <= factor <= 1:
                print("The factor must be between 0 and 1. Nothing sent.")
                continue

        previous_status_id = normalize_id(session.ombc_status.active_operation_mode_id) if session.ombc_status else ""

        await session.send_ombc_instruction(mode, abnormal, delay_s, factor)
        if delay_s > 0:
            continue

        changed = await session.wait_for_ombc_status_change(previous_status_id, timeout=3.0)
        if not changed:
            print("Note: no updated OMBC.Status received within 3 seconds, showing current options anyway.")


class PromptCancelled(Exception):
    pass


async def prompt_number(prompt: str, default: float) -> float:
    """Ask for a number; Enter takes the default, 'c' cancels."""
    while True:
        raw = (await async_input(f"{prompt} [default {default:g}, c=cancel]: ")).strip().lower()
        if raw in {"c", "cancel"}:
            raise PromptCancelled()
        if raw == "":
            return default
        try:
            value = float(raw)
        except ValueError:
            print("Not a number. Try again.")
            continue
        # Also keeps durations and execution times in what datetime can hold
        if math.isfinite(value) and abs(value) <= 1e9:
            return value
        print("Out of range. Try again.")


async def prompt_yes_no(prompt: str) -> bool:
    raw = (await async_input(f"{prompt} [y/N]: ")).strip().lower()
    return raw in {"y", "yes"}


async def prompt_pebc_limit(
    label: str,
    ranges: list[PEBCAllowedLimitRange],
    limit_type: PEBCPowerEnvelopeLimitType,
    default: float,
) -> tuple[float, bool]:
    """Prompt for one limit value. Returns (value, requires_abnormal_condition)."""
    while True:
        value = await prompt_number(f"  {label}", default)
        inside = [r for r in ranges if range_bounds(r)[0] <= value <= range_bounds(r)[1]]
        if inside:
            return value, all(r.abnormal_condition_only for r in inside)
        allowed = ", ".join(limit_range_label(r) for r in ranges) or "<none>"
        print(f"  {value:g} is outside every allowed {enum_text(limit_type)} range ({allowed}).")
        if await prompt_yes_no("  Use it anyway (the RM is expected to reject it)?"):
            return value, False


async def build_pebc_envelopes(session: S2Session) -> tuple[list[PEBCPowerEnvelope], bool]:
    """Interactively build one power envelope per commodity quantity in the current PowerConstraints."""
    envelopes: list[PEBCPowerEnvelope] = []
    abnormal_condition = False

    print("\nBuild PEBC power envelope(s). Press Enter to accept defaults (the least restrictive allowed limits).")
    for quantity, by_type in pebc_limit_ranges(session.pebc_power_constraints).items():
        upper_ranges = by_type[PEBCPowerEnvelopeLimitType.UPPER_LIMIT]
        lower_ranges = by_type[PEBCPowerEnvelopeLimitType.LOWER_LIMIT]
        default_upper = default_pebc_limit(upper_ranges, PEBCPowerEnvelopeLimitType.UPPER_LIMIT)
        default_lower = default_pebc_limit(lower_ranges, PEBCPowerEnvelopeLimitType.LOWER_LIMIT)

        print(f"\n--- {enum_text(quantity)} ---")

        elements: list[PEBCPowerEnvelopeElement] = []
        while True:
            idx = len(elements) + 1
            print(f"\n Element {idx}:")
            while True:
                upper, upper_abnormal = await prompt_pebc_limit(
                    "upper limit", upper_ranges, PEBCPowerEnvelopeLimitType.UPPER_LIMIT, default_upper
                )
                lower, lower_abnormal = await prompt_pebc_limit(
                    "lower limit", lower_ranges, PEBCPowerEnvelopeLimitType.LOWER_LIMIT, default_lower
                )
                if lower <= upper:
                    break
                print(f"  lower limit ({lower:g}) must not exceed upper limit ({upper:g}). Try again.")
            abnormal_condition = abnormal_condition or upper_abnormal or lower_abnormal

            while True:
                duration_s = await prompt_number("  duration in seconds", DEFAULT_PEBC_ENVELOPE_DURATION_S)
                if duration_s > 0:
                    break
                print("  duration must be > 0.")

            elements.append(
                PEBCPowerEnvelopeElement(
                    duration=Duration.from_milliseconds(int(round(duration_s * 1000))),
                    upper_limit=upper,
                    lower_limit=lower,
                )
            )

            if len(elements) == MAX_PEBC_ENVELOPE_ELEMENTS:
                break
            if not await prompt_yes_no(" Add another element after this one?"):
                break

        envelopes.append(
            PEBCPowerEnvelope(
                id=str(uuid.uuid4()),
                commodity_quantity=quantity,
                power_envelope_elements=elements,
            )
        )

    return envelopes, abnormal_condition


async def pebc_menu(session: S2Session) -> None:
    try:
        await session.wait_for_state(timeout=15)
    except asyncio.TimeoutError:
        print("Timed out waiting for PEBC.PowerConstraints.")
        return

    while True:
        await session.drain_unsolicited()
        print_status(session)

        actions = {
            "Refresh": "refresh",
            "Send PEBC.Instruction (set power envelope)": "send",
            "Revoke an instruction": "revoke",
            "Back to control types": "back",
            "Disconnect and go back to services": "disconnect",
        }
        index = await prompt_choice("\nChoose an action:", list(actions), allow_quit=True)
        action = list(actions.values())[index]

        if action == "refresh":
            continue
        if action == "revoke":
            await prompt_revoke(session)
            continue
        if action == "back":
            return
        if action == "disconnect":
            await session.disconnect()
            raise BackToServices()

        if session.pebc_power_constraints is None:
            print("The RM revoked its PEBC.PowerConstraints, wait for new ones.")
            continue
        constraints_id = normalize_id(session.pebc_power_constraints.id)
        try:
            envelopes, abnormal = await build_pebc_envelopes(session)
            delay_s = await prompt_number("Seconds from now to execute", 0)
        except PromptCancelled:
            print("Cancelled, nothing sent.")
            continue

        if session.pebc_power_constraints is None:
            print("The RM revoked its PEBC.PowerConstraints while you were editing, nothing sent.")
            continue
        if normalize_id(session.pebc_power_constraints.id) != constraints_id:
            print("Note: the RM sent new PEBC.PowerConstraints while you were editing; "
                  "the instruction will reference the newest one.")

        if abnormal:
            print("\n*** WARNING ***")
            print("At least one limit is only allowed under abnormal_condition_only ranges.")
            print("The CLI will therefore send PEBC.Instruction with abnormal_condition=True.")
            print("****************\n")

        await session.send_pebc_instruction(envelopes, abnormal, delay_s)


async def prompt_revoke(session: S2Session) -> None:
    instructions = session.instructions[::-1]
    options = []
    for instruction in instructions:
        instruction_id = normalize_id(instruction.id)
        status = session.instruction_statuses.get(instruction_id)
        options.append(
            f"{instruction.message_type} {instruction_id}, execution_time {instruction.execution_time.isoformat()}, "
            f"{enum_text(status) if status else 'no status yet'}"
        )
    index = await prompt_choice("\nChoose the instruction to revoke:", options + ["Back"])
    if index == len(instructions):
        return

    instruction = instructions[index]
    reply = await session.revoke_instruction(instruction)
    print(f"RevokeObject {normalize_id(instruction.id)}: reception status {reception_text(reply)}")


async def no_control_menu(session: S2Session) -> None:
    while True:
        await session.drain_unsolicited()
        print_status(session)

        options = [
            "Refresh",
            "Back to control types",
            "Disconnect and go back to services",
        ]
        index = await prompt_choice("\nChoose an action:", options, allow_quit=True)

        if index == 0:
            continue
        if index == 1:
            return
        if index == 2:
            await session.disconnect()
            raise BackToServices()


async def control_type_menu(session: S2Session) -> None:
    while True:
        await session.drain_unsolicited()
        print_status(session)

        offered = available_control_types(session.rm_details)
        if not offered:
            print("RM did not report any available control types.")
            return

        options = ["Refresh"] + [enum_text(ct) for ct in offered]
        options.append("Disconnect and go back to services")

        index = await prompt_choice("\nChoose a control type:", options, allow_quit=True)

        if index == 0:
            continue

        if index == len(options) - 1:
            await session.disconnect()
            raise BackToServices()

        selected = offered[index - 1]
        reply = await session.select_control_type(selected)
        print(f"SelectControlType result: {reception_text(reply)}")

        if selected == ControlType.OPERATION_MODE_BASED_CONTROL:
            await ombc_menu(session)
        elif selected == ControlType.POWER_ENVELOPE_BASED_CONTROL:
            await pebc_menu(session)
        elif selected == ControlType.NOT_CONTROLABLE:
            await no_control_menu(session)
        else:
            print(f"No interactive flow implemented for {enum_text(selected)} yet.")


async def run_service_session(
    bus: Any,
    message_cls: Any,
    message_type_cls: Any,
    service: ServiceCandidate,
    args: argparse.Namespace,
    client_id: str,
) -> None:
    async with S2Session(
        bus=bus,
        message_cls=message_cls,
        message_type_cls=message_type_cls,
        service=service,
        client_id=client_id,
        keepalive_s=args.keepalive,
        verbose=args.verbose,
    ) as session:
        await session.connect()
        await session.bootstrap()
        print_status(session)
        await control_type_menu(session)


async def async_main(args: argparse.Namespace) -> int:
    BusType, Message, MessageType, MessageBus, AuthAnonymous = load_dbus()
    bus_type = BusType.SYSTEM if args.dbus == "system" else BusType.SESSION
    auth = AuthAnonymous() if args.auth == "anonymous" else None
    bus = await MessageBus(bus_type=bus_type, auth=auth).connect()

    print("Collecting services ...")
    while True:
        services = await scan_s2_services(bus, Message, MessageType, prefix=args.filter)
        if not services:
            print("No S2-capable services found on D-Bus.")
            return 1

        options = ["Refresh"] + [item.label for item in services]

        index = await prompt_choice(
            "\nSelect an S2-capable service:",
            options,
            allow_quit=True,
        )

        if index == 0:
            print("Refreshing services ...")
            continue

        service = services[index - 1]
        print(f"\nConnecting to {service.label}\n")

        try:
            session_client_id = f"{args.client_id}-{uuid.uuid4().hex[:8]}"
            await run_service_session(bus, Message, MessageType, service, args, session_client_id)
        except BackToServices as exc:
            if str(exc):
                print(f"\n{exc}\n")
        except S2CliError as exc:
            print(f"\nError: {exc}\n")

    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dbus", choices=("system", "session"), default="system", help="Which D-Bus to use.")
    parser.add_argument("--auth", choices=("external", "anonymous"), default="external", help="Which D-Bus auth method to use.")
    parser.add_argument("--filter", default=None, help="Case-insensitive substring filter for service names.")
    parser.add_argument("--client-id", default=DEFAULT_CLIENT_ID, help="S2 client id for Connect/Message calls.")
    parser.add_argument("--keepalive", type=int, default=DEFAULT_KEEPALIVE_S, help="KeepAlive interval in seconds.")
    parser.add_argument("--verbose", action="store_true", help="Print raw incoming/outgoing S2 JSON payloads.")
    return parser


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()
    try:
        return asyncio.run(async_main(args))
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130
    except S2CliError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
