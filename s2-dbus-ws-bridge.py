#!/usr/bin/env python3
import argparse
import sys
import os
import asyncio
import websockets

for lib in ('aiovelib', 'resflex-open-s2-hems-connector'):
    sys.path.insert(1, os.path.join(os.path.dirname(__file__), 'ext', lib))
from aiovelib.service import Service, IntegerItem, DoubleItem, TextItem
from aiovelib.s2 import S2ServerItem
from aiovelib.client import Monitor
from aiovelib.localsettings import SettingsService, Setting, SETTINGS_SERVICE
from s2python.common import PowerMeasurement, ResourceManagerDetails
from s2python.s2_parser import S2Parser

VERSION = '0.1'

dbus_server = None
ws_server = None
current_client = None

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
            raise RuntimeError(
                "Neither dbus-fast nor dbus-next is available. Install one of them on the target system."
            ) from exc

class RmDevice(Service):
    """The RM as a device on D-Bus, as a CEM on the GX such as Opportunity Loads expects it."""

    def __init__(self, bus, name, instance, connection, has_model):
        super().__init__(bus, name)
        self.add_item(TextItem('/Mgmt/ProcessName', os.path.basename(__file__)))
        self.add_item(TextItem('/Mgmt/ProcessVersion', VERSION))
        self.add_item(TextItem('/Mgmt/Connection', connection))
        self.add_item(IntegerItem('/DeviceInstance', instance))
        self.add_item(IntegerItem('/ProductId', 0))
        self.add_item(IntegerItem('/Connected', 0))
        # Known from the RM's messages only, so without a value until it sends them.
        texts = ['/ProductName', '/CustomName', '/Serial', '/FirmwareVersion']
        if has_model:
            texts.append('/Model')
        self.from_rm = [TextItem(path) for path in texts]
        self.from_rm += [DoubleItem(path) for path in ('/Ac/L1/Power', '/Ac/L2/Power', '/Ac/L3/Power', '/Ac/Power')]
        for item in self.from_rm:
            self.add_item(item)

    def rm_connected(self, connected):
        with self as s:
            s['/Connected'] = int(connected)
            for item in self.from_rm:
                s[item.path] = None

    def rm_sent(self, message):
        try:
            msg = S2Parser.parse_as_any_message(message)
        except Exception:  # s2python raises more than S2ValidationError; the CEM is the one to refuse the message
            return
        with self as s:
            if isinstance(msg, ResourceManagerDetails):
                s['/ProductName'] = ' '.join(filter(None, (msg.manufacturer, msg.model))) or None
                s['/CustomName'] = msg.name
                s['/Serial'] = msg.serial_number
                s['/FirmwareVersion'] = msg.firmware_version
                if '/Model' in self.objects:
                    s['/Model'] = msg.model
            elif isinstance(msg, PowerMeasurement):
                power = {v.commodity_quantity.value: v.value for v in msg.values}
                phases = [power.get(f'ELECTRIC.POWER.L{n}') for n in '123']
                for n, phase in zip('123', phases):
                    s[f'/Ac/L{n}/Power'] = phase
                measured = [phase for phase in phases if phase is not None]
                s['/Ac/Power'] = power.get('ELECTRIC.POWER.3_PHASE_SYMMETRIC', sum(measured) if measured else None)

async def device_instance(bus, device_class, port):
    """From localsettings, as other device services; on a bus without localsettings, such as a laptop's, 50."""
    instance = f'{device_class}:50'
    monitor = await Monitor.create(bus, handlers={SETTINGS_SERVICE: SettingsService})
    settings = monitor.get_service(SETTINGS_SERVICE)
    if settings is not None:
        path = f'/Settings/Devices/s2bridge_{port}/ClassAndVrmInstance'
        await settings.add_settings(Setting(path, instance))
        instance = settings.get_value(path)
        if not instance.startswith(f'{device_class}:'):  # started with another --type before
            await settings.set_value(path, device_class + instance[instance.index(':'):])  # localsettings moves it to a free one
            instance = await settings.fetch_value(path)
    return int(instance.split(':')[1])

async def handler(websocket):
    global current_client
    current_client = websocket
    dbus_server.service.rm_connected(True)
    print("New WebSocket client connected")
    try:
        async for message in websocket:
            print(f"websocket -> dbus: {message}")
            if dbus_server.is_connected:
                try:
                    dbus_server._send_message(message)
                except Exception as e:
                    print(f"Error sending message to D-Bus: {e}")
    except websockets.exceptions.ConnectionClosed:
        print("WebSocket connection closed")
    finally:
        if current_client is websocket:
            current_client = None
            dbus_server.service.rm_connected(False)
            if dbus_server.is_connected:  # else the CEM would keep the RM's last state and claim
                print("RM left: ending the CEM's session")
                dbus_server._send_disconnect("RM disconnected")
                await dbus_server._destroy_connection("RM disconnected")

async def onMessageFromDbus(message):
    print(f"dbus -> websocket: {message}")
    if current_client is not None:
        try:
            await current_client.send(message)
        except Exception as e:
            print(f"Error sending message to WebSocket client: {e}")

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dbus", choices=("system", "session"), default="system", help="Which D-Bus to use.")
    parser.add_argument("--auth", choices=("external", "anonymous"), default="external", help="Which D-Bus auth method to use.")
    parser.add_argument("--port", type=int, default=8765, help="WebSocket port; HTTPS too with --s2connect.")
    parser.add_argument("--type", choices=("acload", "heatpump", "evcharger", "s2bridge"), default="acload",
                        help="Device type of the D-Bus service. The CEMs on a GX, such as Opportunity Loads, don't know s2bridge and leave it alone. Default: acload.")
    parser.add_argument("--s2connect", action="store_true", help="Use S2 Connect: mDNS, pairing and TLS.")
    parser.add_argument("--rm-code", help="With --s2connect: the pairing code of an RM that long-polls.")
    parser.add_argument("--host", help="With --s2connect: host name in the URLs. Default: the mDNS name, else the IP address of the default route.")
    return parser

async def main():
    global dbus_server
    global ws_server

    parser = build_arg_parser()
    args = parser.parse_args()

    BusType, Message, MessageType, MessageBus, AuthAnonymous = load_dbus()
    bus_type = BusType.SYSTEM if args.dbus == "system" else BusType.SESSION
    auth = AuthAnonymous() if args.auth == "anonymous" else None
    bus = await MessageBus(bus_type=bus_type, auth=auth).connect()

    name = f's2bridge.port_{args.port}' if args.type == 's2bridge' else f'{args.type}.s2bridge_{args.port}'
    service = RmDevice(bus, f'com.victronenergy.{name}', await device_instance(bus, args.type, args.port),
                       f"{'S2 Connect' if args.s2connect else 'WebSocket'} port {args.port}", args.type == 'evcharger')

    dbus_server = S2ServerItem('/S2/0/Rm')
    service.add_item(dbus_server)
    dbus_server._on_s2_message = onMessageFromDbus
    # Every message to the CEM passes here, in plain mode and with --s2connect.
    to_cem = dbus_server._send_message
    def send_and_show(message):
        to_cem(message)
        service.rm_sent(message)
    dbus_server._send_message = send_and_show
    await dbus_server.set_ready()
    # With all paths in place: a CEM reads them as soon as it sees the name.
    await service.register()

    if args.s2connect:
        import s2connect
        # avahi runs on the local system bus. With --auth anonymous the bus is another
        # machine's, such as a GX's over TCP, whose name isn't this machine's.
        avahi = bus if args.dbus == "system" and args.auth == "external" else None
        done, _ = await asyncio.wait([asyncio.create_task(s2connect.run(dbus_server, args.port, args.host, args.rm_code, avahi)),
                                      asyncio.create_task(bus.wait_for_disconnect())], return_when=asyncio.FIRST_COMPLETED)
        await done.pop()  # raises what ended it, if anything
        return

    ws_server = await websockets.serve(handler, None, args.port)
    print(f"WebSocket server running on ws://localhost:{args.port}")
    await asyncio.gather(ws_server.wait_closed(), bus.wait_for_disconnect())

if __name__ == "__main__":
    asyncio.run(main())