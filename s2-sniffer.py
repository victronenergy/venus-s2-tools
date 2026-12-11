#!/usr/bin/env python3
"""Passive S2 message sniffer for D-Bus.

Features:
- Capture both S2 directions:
  - RM -> CEM via Message signal
  - CEM -> RM via Message method call
- Resolve transient owner names (:1.x) to Victron service names
- Optional filters by service and/or message type
- Optional hiding of ReceptionStatus
- Compact terminal output with optional JSON preview truncation
- Optional full-message append log file
- One JSON object per line with --json, for scripts
- In a terminal, single keys that change the output while it runs
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import sys
import termios
import traceback
from datetime import datetime, timezone
from typing import Any, Optional

S2_IFACE = "com.victronenergy.S2"
RM_PATH = "/S2/0/Rm"
DBUS_NAME = "org.freedesktop.DBus"
DBUS_PATH = "/org/freedesktop/DBus"
VIC_PREFIX = "com.victronenergy."
KEEP_TRUNCATED = 100  # truncated messages that the f key can show in full


class S2SnifferError(RuntimeError):
    pass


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
            raise S2SnifferError(
                "Neither dbus-fast nor dbus-next is available. Install one of them on the target system."
            ) from exc


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def get_message_type(payload: str) -> Optional[str]:
    try:
        data = json.loads(payload)
        message_type = data.get("message_type") or data.get("MessageType")
    except (ValueError, AttributeError):
        return None
    return message_type if isinstance(message_type, str) else None


class S2Sniffer:
    def __init__(
        self,
        bus: Any,
        message_cls: Any,
        message_type_cls: Any,
        service_filter: Optional[str] = None,
        message_type_filter: Optional[str] = None,
        hide_reception_status: bool = False,
        hide_power_measurement: bool = False,
        hide_keep_alive: bool = False,
        max_preview_lines: int = 40,
        full_log_file: Optional[str] = None,
        json_lines: bool = False,
        count: Optional[int] = None,
    ):
        self.bus = bus
        self.Message = message_cls
        self.MessageType = message_type_cls
        self.service_filter = service_filter
        self.message_type_filter = message_type_filter
        self.hide_reception_status = hide_reception_status
        self.hide_power_measurement = hide_power_measurement
        self.hide_keep_alive = hide_keep_alive
        self.max_preview_lines = max_preview_lines
        self.full_log_file = full_log_file
        self.json_lines = json_lines
        self.count = count

        self._handler_installed = False
        self._message_count = 0
        self._closed = False
        self._owner_to_service: dict[str, str] = {}
        self._full_log_handle: Optional[Any] = None
        self.output = print  # KeyCommands holds the output here while paused
        self.truncated: Optional[dict[int, str]] = None  # number -> message, if KeyCommands sets {}
        # (CEM bus name, serial) -> (cem_id, rm_service) for in-flight KeepAlive calls
        self._pending_keepalives: dict[tuple[str, int], tuple[str, str]] = {}

    async def __aenter__(self) -> "S2Sniffer":
        self.install_handler()
        await self.add_match(
            "type='signal',"
            f"sender='{DBUS_NAME}',"
            f"interface='{DBUS_NAME}',"
            f"path='{DBUS_PATH}',"
            "member='NameOwnerChanged'"
        )
        await self.refresh_name_cache()
        # The last D-Bus calls: dbus-fast matches replies to calls by serial only, so once the
        # sniffer eavesdrops method returns, a reply to a CEM could end a pending call of ours.
        await self.add_signal_matches()
        if self.full_log_file:
            self._full_log_handle = open(self.full_log_file, "a", encoding="utf-8")
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    def install_handler(self) -> None:
        if self._handler_installed:
            return

        def process(message: Any) -> None:
            if self._closed:
                return

            if (
                message.message_type == self.MessageType.SIGNAL
                and message.path == DBUS_PATH
                and message.interface == DBUS_NAME
                and message.member == "NameOwnerChanged"
            ):
                try:
                    name, old_owner, new_owner = message.body
                except Exception:
                    return
                self._handle_name_owner_changed(str(name), str(old_owner), str(new_owner))
                return

            # Handle Connect/Disconnect method calls and Disconnect signals
            if message.path == RM_PATH and message.interface == S2_IFACE:
                if message.member == "Connect":
                    if message.message_type == self.MessageType.METHOD_CALL:
                        try:
                            cem_id = str(message.body[0]) if message.body else "<unknown>"
                            keep_alive_interval = int(message.body[1]) if len(message.body) > 1 else None
                        except Exception:
                            cem_id = "<unknown>"
                            keep_alive_interval = None
                        direction = "CEM_TO_RM"
                        rm_service = self.resolve_service_name(message.destination)
                        self._print_connection_event("CONNECT", direction, cem_id, rm_service, keep_alive_interval=keep_alive_interval)
                        return

                elif message.member == "Disconnect":
                    if message.message_type == self.MessageType.METHOD_CALL:
                        try:
                            cem_id = str(message.body[0]) if message.body else "<unknown>"
                        except Exception:
                            cem_id = "<unknown>"
                        direction = "CEM_TO_RM"
                        rm_service = self.resolve_service_name(message.destination)
                        self._print_connection_event("DISCONNECT_REQUEST", direction, cem_id, rm_service)
                        return
                    elif message.message_type == self.MessageType.SIGNAL:
                        try:
                            cem_id = str(message.body[0]) if message.body else "<unknown>"
                            reason = str(message.body[1]) if len(message.body) > 1 else None
                        except Exception:
                            cem_id = "<unknown>"
                            reason = None
                        direction = "RM_TO_CEM"
                        rm_service = self.resolve_service_name(message.sender)
                        self._print_connection_event("DISCONNECT", direction, cem_id, rm_service, reason=reason)
                        return

                elif message.member == "KeepAlive":
                    if message.message_type == self.MessageType.METHOD_CALL:
                        try:
                            cem_id = str(message.body[0]) if message.body else "<unknown>"
                        except Exception:
                            cem_id = "<unknown>"
                        rm_service = self.resolve_service_name(message.destination)
                        try:
                            serial = int(message.serial)
                            self._pending_keepalives[(message.sender, serial)] = (cem_id, rm_service)
                        except Exception:
                            pass
                        if not self.hide_keep_alive:
                            self._print_connection_event("KEEP_ALIVE", "CEM_TO_RM", cem_id, rm_service)
                        return

            # KeepAlive reply: METHOD_RETURN from RM back to CEM
            if (
                message.message_type == self.MessageType.METHOD_RETURN
                and message.reply_serial is not None
            ):
                pending = self._pending_keepalives.pop((message.destination, int(message.reply_serial)), None)
                if pending is not None:
                    cem_id, rm_service = pending
                    if not self.hide_keep_alive:
                        try:
                            accepted = bool(message.body[0]) if message.body else True
                        except Exception:
                            accepted = True
                        self._print_connection_event(
                            "KEEP_ALIVE_OK" if accepted else "KEEP_ALIVE_REJECTED",
                            "RM_TO_CEM",
                            cem_id,
                            rm_service,
                        )
                    return

            if message.path != RM_PATH or message.interface != S2_IFACE or message.member != "Message":
                return

            if message.message_type == self.MessageType.SIGNAL:
                try:
                    client_id, raw_payload = message.body
                except Exception:
                    return
                direction = "RM_TO_CEM"
                cem_id = str(client_id)
                rm_service = self.resolve_service_name(message.sender)

            elif message.message_type == self.MessageType.METHOD_CALL:
                try:
                    client_id, raw_payload = message.body
                except Exception:
                    return
                direction = "CEM_TO_RM"
                cem_id = str(client_id)
                rm_service = self.resolve_service_name(message.destination)

            else:
                return

            msg_type = get_message_type(str(raw_payload))

            if self.hide_reception_status and msg_type == "ReceptionStatus":
                return
            if self.hide_power_measurement and msg_type == "PowerMeasurement":
                return

            if self.message_type_filter:
                if msg_type is None or self.message_type_filter.lower() not in msg_type.lower():
                    return

            if not self._shows_service(cem_id, rm_service):
                return

            self._print_message(direction, cem_id, rm_service, raw_payload, msg_type)

        def handler(message: Any) -> bool:
            try:
                process(message)
            except BrokenPipeError:  # the reader of stdout is gone, such as head
                os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
                self._closed = True
            except Exception:
                traceback.print_exc()
            # Claim every eavesdropped call, and keep the exceptions of process() from dbus-fast:
            # it answers an unclaimed call with UnknownMethod and a raising handler with
            # InternalError, which the CEM would get in place of the RM's reply.
            return message.destination != self.bus.unique_name

        self.bus.add_message_handler(handler)
        self._handler_installed = True

    async def add_signal_matches(self) -> None:
        rules = [
            (
                "type='signal',"
                f"interface='{S2_IFACE}',"
                f"path='{RM_PATH}',"
                "eavesdrop='true',"
                "member='Message'"
            ),
            (
                "type='method_call',"
                f"interface='{S2_IFACE}',"
                f"path='{RM_PATH}',"
                "eavesdrop='true',"
                "member='Message'"
            ),
            (
                "type='method_call',"
                f"interface='{S2_IFACE}',"
                f"path='{RM_PATH}',"
                "eavesdrop='true',"
                "member='Connect'"
            ),
            (
                "type='method_call',"
                f"interface='{S2_IFACE}',"
                f"path='{RM_PATH}',"
                "eavesdrop='true',"
                "member='Disconnect'"
            ),
            (
                "type='signal',"
                f"interface='{S2_IFACE}',"
                f"path='{RM_PATH}',"
                "eavesdrop='true',"
                "member='Disconnect'"
            ),
            (
                "type='method_call',"
                f"interface='{S2_IFACE}',"
                f"path='{RM_PATH}',"
                "eavesdrop='true',"
                "member='KeepAlive'"
            ),
            (
                "type='method_return',"
                "eavesdrop='true'"
            ),
        ]

        for rule in rules:
            await self.add_match(rule)

    async def add_match(self, rule: str) -> None:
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
            raise S2SnifferError(f"AddMatch failed for {rule}: {reply.error_name} {reply.body}")

    def _handle_name_owner_changed(self, name: str, old_owner: str, new_owner: str) -> None:
        if not name.startswith(VIC_PREFIX):
            return
        if old_owner:
            self._owner_to_service.pop(old_owner, None)
        if new_owner:
            self._owner_to_service[new_owner] = name

    async def refresh_name_cache(self) -> None:
        reply = await self.bus.call(
            self.Message(
                destination=DBUS_NAME,
                path=DBUS_PATH,
                interface=DBUS_NAME,
                member="ListNames",
            )
        )
        if reply.message_type == self.MessageType.ERROR or not reply.body:
            return

        names = [str(name) for name in reply.body[0]]
        mapping: dict[str, str] = {}

        for name in names:
            if not name.startswith(VIC_PREFIX):
                continue
            owner_reply = await self.bus.call(
                self.Message(
                    destination=DBUS_NAME,
                    path=DBUS_PATH,
                    interface=DBUS_NAME,
                    member="GetNameOwner",
                    signature="s",
                    body=[name],
                )
            )
            if owner_reply.message_type == self.MessageType.ERROR or not owner_reply.body:
                continue
            mapping[str(owner_reply.body[0])] = name

        self._owner_to_service = mapping

    def resolve_service_name(self, name: Optional[str]) -> str:
        if not name:
            return "<unknown>"
        if name.startswith(VIC_PREFIX):
            return name
        if name.startswith(":"):
            return self._owner_to_service.get(name, name)
        return name

    def strip_service_name(self, service: str) -> str:
        if service.startswith(VIC_PREFIX):
            return service[len(VIC_PREFIX):]
        return service

    def _shows_service(self, cem_id: str, rm_service: str) -> bool:
        needle = (self.service_filter or "").lower()
        return needle in self.strip_service_name(rm_service).lower() or needle in cem_id.lower()

    def _print_connection_event(
        self,
        event_type: str,
        direction: str,
        cem_id: str,
        rm_service: str,
        keep_alive_interval: Optional[int] = None,
        reason: Optional[str] = None,
    ) -> None:
        """Print Connect/Disconnect events."""
        if not self._shows_service(cem_id, rm_service):
            return
        self._message_count += 1
        if self.count is not None and self._message_count > self.count:
            self._closed = True
            return

        timestamp = utc_now().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
        rm_display = self.strip_service_name(rm_service)

        if direction == "CEM_TO_RM":
            left, right = cem_id, rm_display
        else:
            left, right = rm_display, cem_id

        if event_type == "CONNECT":
            extra = f" (keep_alive_interval={keep_alive_interval}s)" if keep_alive_interval else ""
            event_msg = f"{timestamp} | '{left}' -> '{right}' | CONNECT{extra}"
        elif event_type == "DISCONNECT":
            extra = f" (reason: {reason})" if reason else ""
            event_msg = f"{timestamp} | '{left}' -> '{right}' | DISCONNECT (confirmed){extra}"
        elif event_type == "DISCONNECT_REQUEST":
            event_msg = f"{timestamp} | '{left}' -> '{right}' | DISCONNECT (requested)"
        elif event_type == "KEEP_ALIVE":
            event_msg = f"{timestamp} | '{left}' -> '{right}' | KEEP_ALIVE"
        elif event_type == "KEEP_ALIVE_OK":
            event_msg = f"{timestamp} | '{left}' -> '{right}' | KEEP_ALIVE (ok)"
        elif event_type == "KEEP_ALIVE_REJECTED":
            event_msg = f"{timestamp} | '{left}' -> '{right}' | KEEP_ALIVE (rejected)"
        else:
            event_msg = f"{timestamp} | '{left}' -> '{right}' | {event_type}"

        if self._full_log_handle is not None:
            self._full_log_handle.write(f"{event_msg}\n")
            self._full_log_handle.flush()

        if self.json_lines:
            extra = {"keep_alive_interval": keep_alive_interval, "reason": reason}
            self._print_json(event_type, direction, cem_id, rm_service,
                             **{key: value for key, value in extra.items() if value is not None})
            return

        self.output(event_msg)

    def _print_message(
        self, direction: str, cem_id: str, rm_service: str, raw_payload: Any, msg_type: Optional[str]
    ) -> None:
        self._message_count += 1
        if self.count is not None and self._message_count > self.count:
            self._closed = True
            return

        timestamp = utc_now().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
        rm_display = self.strip_service_name(rm_service)

        if direction == "RM_TO_CEM":
            left = rm_display
            right = cem_id
        else:
            left = cem_id
            right = rm_display

        try:
            message_json = json.loads(str(raw_payload))
        except (json.JSONDecodeError, ValueError):
            message_json = {"raw": str(raw_payload)}

        s2_json = json.dumps(message_json, indent=2, sort_keys=True, default=str, ensure_ascii=False)
        header = f"{timestamp} | '{left}' -> '{right}' | S2:"

        if self._full_log_handle is not None:
            self._full_log_handle.write(f"{header} {s2_json}\n")
            self._full_log_handle.flush()

        if self.json_lines:
            self._print_json("MESSAGE", direction, cem_id, rm_service,
                             message_type=msg_type, payload=message_json)
            return

        if self.max_preview_lines > 0:
            lines = s2_json.splitlines()
            if len(lines) > self.max_preview_lines:
                shown = "\n".join(lines[: self.max_preview_lines])
                hidden = len(lines) - self.max_preview_lines
                self.output(f"{header} {shown}")
                if self.truncated is not None:
                    self.truncated[self._message_count] = f"{header} {s2_json}"
                    if len(self.truncated) > KEEP_TRUNCATED:
                        del self.truncated[next(iter(self.truncated))]
                    self.output(f"... [{hidden} more JSON lines hidden; press f, then {self._message_count}, to show them]")
                elif self.full_log_file:
                    self.output(f"... [{hidden} more JSON lines hidden; full message in {self.full_log_file}]")
                else:
                    self.output("... [{hidden} more JSON lines hidden; use --max-preview-lines 0 or --full-log-file <path>]".format(hidden=hidden))
                return

        self.output(f"{header} {s2_json}")

    def _print_json(self, event: str, direction: str, cem_id: str, rm_service: str, **fields: Any) -> None:
        record = {
            "time": utc_now().isoformat(timespec="milliseconds"),
            "event": event,
            "direction": direction,
            "rm_service": rm_service,
            "cem_id": cem_id,
            **fields,
        }
        print(json.dumps(record, default=str, ensure_ascii=False), flush=True)

    async def close(self) -> None:
        self._closed = True

        if self._full_log_handle is not None:
            try:
                self._full_log_handle.close()
            except Exception:
                pass
            self._full_log_handle = None

        # Not remove_message_handler(): without the handler, dbus-fast answers the calls
        # the bus still forwards.
        self.bus.disconnect()

    async def run(self) -> None:
        print("Listening for S2 messages on D-Bus (both directions)...", file=sys.stderr)
        if self.service_filter:
            print(f"  Service filter: {self.service_filter}", file=sys.stderr)
        if self.message_type_filter:
            print(f"  Message type filter: {self.message_type_filter}", file=sys.stderr)
        if self.hide_reception_status:
            print("  Hiding ReceptionStatus", file=sys.stderr)
        if self.hide_power_measurement:
            print("  Hiding PowerMeasurement", file=sys.stderr)
        if self.hide_keep_alive:
            print("  Hiding KeepAlive", file=sys.stderr)
        if self.max_preview_lines > 0:
            print(f"  Max preview lines: {self.max_preview_lines}", file=sys.stderr)
        else:
            print("  Max preview lines: unlimited", file=sys.stderr)
        if self.full_log_file:
            print(f"  Full log file: {self.full_log_file}", file=sys.stderr)
        if self.count:
            print(f"  Max messages: {self.count}", file=sys.stderr)
        print("Press Ctrl+C to stop.", file=sys.stderr)

        while not self._closed:
            await asyncio.sleep(0.1)


class KeyCommands:
    """Single keys that change the output while the sniffer runs, listed on the terminal's last line.

    The lines above it form a scroll region, so the output scrolls and the key line stays.
    """

    def __init__(self, sniffer: S2Sniffer):
        self.sniffer = sniffer
        self.fd = sys.stdin.fileno()
        self.saved_mode = termios.tcgetattr(self.fd)
        self.active = False  # the terminal is in cbreak mode with the key line
        self.held: Optional[list[str]] = None  # output while paused
        self.prompt: Optional[str] = None  # a question waiting for an answer
        self.on_answer: Any = None
        self.answer = ""

    def __enter__(self) -> "KeyCommands":
        self.sniffer.truncated = {}
        loop = asyncio.get_running_loop()
        loop.add_signal_handler(signal.SIGWINCH, self.set_scroll_region)
        loop.add_signal_handler(signal.SIGTSTP, self.suspend)
        loop.add_signal_handler(signal.SIGCONT, self.resume)
        for sig in (signal.SIGTERM, signal.SIGQUIT):
            loop.add_signal_handler(sig, self.exit_on_signal, sig)
        self.take_terminal()
        return self

    def __exit__(self, *exc: Any) -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGWINCH, signal.SIGTSTP, signal.SIGCONT, signal.SIGTERM, signal.SIGQUIT):
            loop.remove_signal_handler(sig)
        self.release_terminal()
        if self.held:
            print("\n".join(self.held))

    def exit_on_signal(self, sig: int) -> None:
        self.__exit__()
        signal.signal(sig, signal.SIG_DFL)
        os.kill(os.getpid(), sig)

    def suspend(self) -> None:
        self.release_terminal()
        os.kill(os.getpid(), signal.SIGSTOP)

    def resume(self) -> None:
        if not self.active and key_commands_possible():
            self.take_terminal()

    def take_terminal(self) -> None:
        # Keys without Enter and without echo. Not tty.setcbreak(): on Venus OS, termios is in
        # the package asyncio needs; tty.py and curses are in separate packages.
        mode = termios.tcgetattr(self.fd)
        mode[3] &= ~(termios.ICANON | termios.ECHO)
        mode[6][termios.VMIN] = 1
        mode[6][termios.VTIME] = 0
        termios.tcsetattr(self.fd, termios.TCSADRAIN, mode)
        asyncio.get_running_loop().add_reader(self.fd, self.read_keys)
        self.active = True
        print()  # a free last line for the keys
        self.set_scroll_region()

    def release_terminal(self) -> None:
        if not self.active:
            return
        self.active = False
        asyncio.get_running_loop().remove_reader(self.fd)
        rows = os.get_terminal_size().lines
        sys.stdout.write(f"\x1b[r\x1b[{rows};1H\x1b[2K")
        sys.stdout.flush()
        termios.tcsetattr(self.fd, termios.TCSADRAIN, self.saved_mode)

    def set_scroll_region(self) -> None:
        if not self.active:
            return
        rows = os.get_terminal_size().lines
        sys.stdout.write(f"\x1b[1;{rows - 1}r\x1b[{rows - 1};1H")
        self.draw()

    def draw(self) -> None:
        columns, rows = os.get_terminal_size()
        sys.stdout.write(f"\x1b7\x1b[{rows};1H\x1b[2K\x1b[7m{self.key_line()[:columns]}\x1b[0m\x1b8")
        sys.stdout.flush()

    def key_line(self) -> str:
        if self.prompt:
            return f"{self.prompt}: {self.answer}_   (Enter: OK, Esc: cancel)"
        s = self.sniffer

        def on_off(shown: bool) -> str:
            return "on" if shown else "off"

        return (
            ("PAUSED | " if self.held is not None else "")
            + f"[p]owerMeasurement {on_off(not s.hide_power_measurement)} "
            f"[r]eceptionStatus {on_off(not s.hide_reception_status)} "
            f"[k]eepAlive {on_off(not s.hide_keep_alive)} "
            f"[t]ype {s.message_type_filter or '*'} [s]ervice {s.service_filter or '*'} "
            "[f]ull JSON [c]lear [space] pause, Ctrl+C quit"
        )

    def read_keys(self) -> None:
        keys = os.read(self.fd, 64).decode(errors="ignore")
        if keys.startswith("\x1b") and len(keys) > 1:
            return  # an escape sequence, such as an arrow key or Alt+key
        for key in keys:
            self.handle_key(key)
        self.draw()

    def handle_key(self, key: str) -> None:
        if self.prompt:
            self.handle_answer_key(key)
            return
        s = self.sniffer
        if key == "p":
            s.hide_power_measurement = not s.hide_power_measurement
        elif key == "r":
            s.hide_reception_status = not s.hide_reception_status
        elif key == "k":
            s.hide_keep_alive = not s.hide_keep_alive
        elif key == "t":
            self.ask("Show S2 messages whose type contains (empty: all)",
                     lambda text: setattr(s, "message_type_filter", text or None))
        elif key == "s":
            self.ask("Show S2 messages whose RM service or CEM id contains (empty: all)",
                     lambda text: setattr(s, "service_filter", text or None))
        elif key == "f":
            self.ask("Show the full JSON of message number", self.show_full)
        elif key == "c":
            sys.stdout.write("\x1b[2J\x1b[H")
        elif key == " ":
            self.toggle_pause()

    def ask(self, prompt: str, on_answer: Any) -> None:
        self.prompt, self.on_answer, self.answer = prompt, on_answer, ""

    def handle_answer_key(self, key: str) -> None:
        if key in "\r\n":
            self.prompt = None
            self.on_answer(self.answer.strip())
        elif key == "\x1b":
            self.prompt = None
        elif key in "\x7f\b":
            self.answer = self.answer[:-1]
        elif key.isprintable():
            self.answer += key

    def show_full(self, text: str) -> None:
        number = int(text) if text.isdecimal() else None
        print(self.sniffer.truncated.get(number, f"No truncated message {text}; the last {KEEP_TRUNCATED} are kept."))

    def toggle_pause(self) -> None:
        if self.held is None:
            self.held = []
            self.sniffer.output = self.held.append
        else:
            self.sniffer.output = print
            if self.held:
                print("\n".join(self.held))
            self.held = None


def key_commands_possible() -> bool:
    """A terminal on stdin and stdout, with the sniffer in its foreground when it starts or
    continues: tcsetattr() from the background, as after `&` or `bg`, stops it with SIGTTOU."""
    return (
        sys.stdin.isatty()
        and sys.stdout.isatty()
        and os.tcgetpgrp(sys.stdin.fileno()) == os.getpgrp()
    )


async def async_main(args: argparse.Namespace) -> int:
    BusType, Message, MessageType, MessageBus, AuthAnonymous = load_dbus()
    bus_type = BusType.SYSTEM if args.dbus == "system" else BusType.SESSION
    auth = AuthAnonymous() if args.auth == "anonymous" else None
    bus = await MessageBus(bus_type=bus_type, auth=auth).connect()

    async with S2Sniffer(
        bus=bus,
        message_cls=Message,
        message_type_cls=MessageType,
        service_filter=args.service,
        message_type_filter=args.message_type,
        hide_reception_status=args.hide_reception_status,
        hide_power_measurement=args.hide_power_measurement,
        hide_keep_alive=args.hide_keep_alive,
        max_preview_lines=args.max_preview_lines,
        full_log_file=args.full_log_file,
        json_lines=args.json,
        count=args.count,
    ) as sniffer:
        if key_commands_possible() and not args.json:
            with KeyCommands(sniffer):
                await sniffer.run()
        else:
            await sniffer.run()

    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dbus", choices=("system", "session"), default="system", help="Which D-Bus to use.")
    parser.add_argument("--auth", choices=("external", "anonymous"), default="external", help="Which D-Bus auth method to use.")
    parser.add_argument("--service", default=None, help="Filter by CEM id or RM service substring.")
    parser.add_argument("--message-type", default=None, help="Filter by S2 message_type substring.")
    parser.add_argument(
        "--hide-reception-status",
        action="store_true",
        help="Hide S2 messages where message_type is ReceptionStatus.",
    )
    parser.add_argument(
        "--hide-power-measurement",
        action="store_true",
        help="Hide S2 messages where message_type is PowerMeasurement.",
    )
    parser.add_argument(
        "--hide-keep-alive",
        action="store_true",
        help="Hide KeepAlive method calls.",
    )
    parser.add_argument(
        "--max-preview-lines",
        type=int,
        default=40,
        help="Maximum S2 JSON lines printed per message (0 = unlimited).",
    )
    parser.add_argument(
        "--full-log-file",
        default=None,
        help="Optional file path where full S2 messages are appended.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print one JSON object per line instead of the human-readable output.",
    )
    parser.add_argument("--count", type=int, default=None, help="Stop after this many messages.")
    return parser


def main() -> int:
    args = build_arg_parser().parse_args()
    try:
        return asyncio.run(async_main(args))
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except S2SnifferError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
