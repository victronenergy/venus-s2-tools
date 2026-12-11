"""S2 Connect for s2-dbus-ws-bridge.py: pairing, session setup and mDNS.

Uses s2_cem_lib from https://github.com/ElaadNL/resflex-open-s2-hems-connector
as pairing and communication server. Only its WebSocket view is replaced, so S2
messages pass through to D-Bus instead of being handled by its own CEM logic.
"""
import asyncio
import atexit
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import termios
import threading
import uuid
from pathlib import Path

import aiohttp
import yarl
from aiohttp import web
from aiovelib.s2 import S2ConnEventType
from s2python.common import EnergyManagementRole, Handshake, ReceptionStatus, ReceptionStatusValues
from s2python.version import S2_VERSION

try:
    from dbus_fast import Message, MessageType
except ImportError:
    from dbus_next import Message, MessageType

import s2_cem_lib.pairing.views
from s2_cem_lib import S2CemApp
from s2_cem_lib.connection.views import get_views as get_connection_views
from s2_cem_lib.const import S2_CONNECTION_PATH, S2_PAIRING_PATH, S2_WS_PATH
from s2_cem_lib.pairing.pairing_server import _PairedNode
from s2_cem_lib.pairing.persistence import save_paired_nodes
from s2_cem_lib.pairing.pairing_models import CommunicationProtocol, Deployment, EndpointDescription, Role, S2NodeDescription
from s2_cem_lib.pairing.token import Token
from s2_cem_lib.pairing.views import get_views as get_pairing_views
from s2_cem_lib.websocket.ws_view import S2WebSocketView

# In the home folder, which on Venus OS is in /data: the rootfs is read-only, and replaced by updates.
STATE_DIR = Path.home() / ".local" / "state" / "s2-dbus-ws-bridge"
SERIAL_FILE = Path("/data/venus/serial-number")
MDNS_ALIASES = Path("/usr/sbin/venus-mdns-aliases")
INITIATE_SESSION_PATH = f"{S2_CONNECTION_PATH}/v1/initiateSession"

log = logging.getLogger("s2connect")

# The initiateSessionUrl that s2_cem_lib hands out lacks the slash a base URL ends with,
# so an RM that joins "v1/" to it, as s2-rust does, misses the connection API.
s2_cem_lib.pairing.views.S2_CONNECTION_PATH += "/"


class FilePersistence:
    def __init__(self, path):
        self.path = path

    async def load(self):
        return json.loads(self.path.read_text()) if self.path.exists() else None

    async def save(self, data):
        # It holds the access tokens: readable by the owner only, and never half written,
        # also not at a power cut on a GX's flash file system.
        tmp = self.path.with_suffix(".tmp")
        tmp.touch(0o600)
        with tmp.open("w") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(self.path)

    async def remove(self):
        self.path.unlink(missing_ok=True)


class LogHost:
    """s2_cem_lib's event bus, host environment and scheduler: events and notifications go to the log."""

    def send(self, signal, *args):
        log.info("event %s", signal)

    def notify(self, notification_id, title, message):
        log.info("%s: %s", title, message)

    def dismiss(self, notification_id):
        pass

    def create_task(self, coro):
        asyncio.create_task(coro)

    def call_later(self, delay_seconds, cb):
        return asyncio.get_running_loop().call_later(delay_seconds, cb).cancel


def parse(message):
    """The S2 message as a dict, empty if it is no JSON object."""
    try:
        msg = json.loads(message)
    except ValueError:
        return {}
    return msg if isinstance(msg, dict) else {}


class Bridge:
    """Passes S2 messages between the RM's WebSocket and the CEM on D-Bus.

    An RM session runs only together with a CEM session on D-Bus, so that both
    start with a Handshake: the bridge refuses the RM's session until a CEM is
    connected, and ends each session when the other ends. RMs reconnect by
    themselves.

    S2 Connect agrees on the S2 version in initiateSession, so an RM may start
    without a Handshake. The CEM on D-Bus still waits for one: the bridge then
    sends it for the RM, and doesn't pass the CEM's replies to it on to the RM.
    An RM that does send a Handshake gets the CEM's HandshakeResponse.
    """

    def __init__(self, item):
        self.item = item
        self.ws = None
        self.node_id = None
        self.handshake_id = None  # of the Handshake the bridge sent for the RM
        item._on_s2_message = self.from_dbus

    async def run(self, ws, node_id):
        self.ws, self.node_id, self.handshake_id = ws, node_id, None
        first = True
        self.item.service.rm_connected(True)
        try:
            async for msg in ws:
                if msg.type != aiohttp.WSMsgType.TEXT:
                    continue
                if first and parse(msg.data).get("message_type") != "Handshake":
                    self.handshake_id = str(uuid.uuid4())
                    self.to_dbus("bridge", Handshake(message_id=self.handshake_id, role=EnergyManagementRole.RM,
                                                     supported_protocol_versions=[S2_VERSION]).to_json())
                first = False
                self.to_dbus("websocket", msg.data)
        finally:
            self.item.service.rm_connected(False)
            if self.ws is ws:  # else the CEM has left already
                self.ws = None
                if self.item.is_connected:
                    log.info("RM left: ending the CEM's session")
                    self.item._send_disconnect("RM disconnected")
                    await self.item._destroy_connection("RM disconnected")

    def to_dbus(self, sender, message):
        print(f"{sender} -> dbus: {message}")
        if self.item.is_connected:
            self.item._send_message(message)

    async def from_dbus(self, message):
        msg = parse(message)
        if self.handshake_id and msg.get("message_type") == "HandshakeResponse" and "message_id" in msg:
            print(f"dbus -> bridge: {message}")
            self.item._send_message(ReceptionStatus(subject_message_id=msg["message_id"],
                                                    status=ReceptionStatusValues.OK).to_json())
        elif self.handshake_id and msg.get("subject_message_id") == self.handshake_id:
            print(f"dbus -> bridge: {message}")
        elif self.ws is not None:
            print(f"dbus -> websocket: {message}")
            try:
                await self.ws.send_str(message)
            except ConnectionResetError:
                log.warning("RM's WebSocket closing: dropped the CEM's message")

    async def close(self):
        """End the RM's session, and with it the CEM's."""
        if self.ws is not None:
            await self.ws.close()

    async def close_when_cem_leaves(self):
        # A CEM that connects again with the same ID starts a new session too.
        ends = (S2ConnEventType.DISCONNECTED, S2ConnEventType.UNEXPECTED_RECONNECT)
        async for event in self.item.connection_events():
            if event.type in ends and self.ws is not None:
                log.info("CEM left D-Bus, or connected again: closing the RM's WebSocket")
                ws, self.ws = self.ws, None
                await ws.close()


class BridgeWebSocketView(S2WebSocketView):
    async def _run_message_loop(self, ws, pairing_server, node_id, remote):
        try:
            await self.request.app["bridge"].run(ws, node_id)
        finally:
            self._teardown_connection(pairing_server, node_id, ws, remote)


@web.middleware
async def admit_session(request, handler):
    """Refuse an RM's session, with 503 so that it retries, unless it can start with the CEM's.

    One RM at a time. An RM that connects again, as after a half-open connection,
    ends its old session, and with it the CEM's, so that both start again.
    """
    path = request.path.rstrip("/")
    if path not in (INITIATE_SESSION_PATH, S2_WS_PATH):
        return await handler(request)
    bridge = request.app["bridge"]
    if path == INITIATE_SESSION_PATH and bridge.ws is not None:
        # The view checks the request and the RM's access token. The pending access
        # token it makes goes unused; the RM's next initiateSession replaces it.
        response = await handler(request)
        if response.status != 200:
            return response
        if uuid.UUID((await request.json())["clientNodeId"]) == bridge.node_id:
            log.warning("RM connects again: ending its old session")
            await bridge.close()
    elif bridge.ws is None and bridge.item.is_connected:
        return await handler(request)
    log.warning("No CEM on D-Bus, or an RM connected: refusing the RM's session, it will retry")
    raise web.HTTPServiceUnavailable()


@web.middleware
async def prove_pairing(request, handler):
    """Pair an RM only once it has proven that it has the pairing code.

    s2_cem_lib pairs it in requestPairing already, before either side has
    checked the code, so a wrong code would leave a pairing nobody can use, in
    place of the one the RM had. The bridge keeps the new pairing aside until
    requestConnectionDetails has checked the code.

    s2_cem_lib doesn't save the access token it hands out there either, so
    after a restart the RM would no longer get in.
    """
    ctx = request.app["s2_ctx"]
    server = ctx.pairing_server
    unproven = request.app["unproven"]  # node ID: the pairing that requestPairing made
    path = request.path.rstrip("/")
    if not path.endswith(("/requestPairing", "/requestConnectionDetails")):
        return await handler(request)
    # One at a time, with the whole request in: an attempt then never sees, or
    # is left with, the pairing another one has put in place for the moment.
    await request.read()
    async with request.app["proving"]:
        if path.endswith("/requestPairing"):
            before = server.paired_nodes.copy()
            response = await handler(request)
            if response.status != 200:
                return response
            node_id = uuid.UUID((await request.json())["clientNodeDescription"]["id"])
            if node := server.paired_nodes.pop(node_id, None):  # None if unpaired meanwhile
                unproven[node_id] = node
                if node_id in before:
                    server.paired_nodes[node_id] = before[node_id]
                await save_paired_nodes(ctx.persistence, server)
            return response
        attempt = server.get_pairing_attempt(request.headers.get("Authorization", "").rpartition(" ")[2])
        node = attempt and unproven.pop(attempt.client_node_id, None)
        if node:
            previous = server.paired_nodes.get(node.node_id)
            server.paired_nodes[node.node_id] = node  # the view gives it its access token
        response = await handler(request)
        if response.status == 200:
            await save_paired_nodes(ctx.persistence, server)
            if node:
                request.app["asked"].discard(node.node_id)  # paired: asked again after an unpair
        elif node:  # a wrong code
            server.paired_nodes.pop(node.node_id, None)
            if previous:
                server.paired_nodes[node.node_id] = previous
        return response


def local_ip():
    # Connecting a UDP socket sends nothing; it only selects the interface of the
    # default route. Without one, give --host.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]


def make_certificate(host):
    """Return the certificate chain file and key file for host, and the root certificate file.

    S2 Connect wants a LAN server to show a leaf certificate for its host name,
    signed by a self-signed root that the RM pins at pairing. openssl makes them
    on first use; they stay in STATE_DIR, like the pairings.
    """
    STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    root, root_key = STATE_DIR / "root.crt", STATE_DIR / "root.key"
    chain, key = STATE_DIR / f"{host}.crt", STATE_DIR / f"{host}.key"
    new_key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    if not root.exists():
        subprocess.run(["openssl", "req", "-x509", *new_key, "-days", "36500", "-subj", "/CN=s2-dbus-ws-bridge",
                        "-keyout", root_key, "-out", root], check=True, capture_output=True)
    if not chain.exists():
        try:
            san = f"IP:{ipaddress.ip_address(host)}"
        except ValueError:
            san = f"DNS:{host}"
        leaf = subprocess.run(["openssl", "req", "-x509", *new_key, "-days", "3650", "-subj", f"/CN={host}",
                               "-CA", root, "-CAkey", root_key, "-keyout", key,
                               "-addext", f"subjectAltName={san}", "-addext", "basicConstraints=CA:FALSE"],
                              check=True, capture_output=True, text=True).stdout
        chain.write_text(leaf + root.read_text())
    return chain, key, root


def fingerprint(pem):
    """SHA256 of the first certificate in pem."""
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem[:pem.index(ssl.PEM_FOOTER) + len(ssl.PEM_FOOTER)])).digest()


async def avahi_call(bus, path, interface, member, signature="", body=()):
    reply = await bus.call(Message(destination="org.freedesktop.Avahi", path=path,
                                   interface=f"org.freedesktop.Avahi.{interface}",
                                   member=member, signature=signature, body=list(body)))
    if reply.message_type is MessageType.ERROR:
        raise RuntimeError(f"avahi {member}: {reply.error_name} {reply.body}")
    return reply.body


async def mdns_host(avahi):
    """The host name that mDNS resolves to this machine, or None without avahi.

    From Venus OS v3.90-beta15 on, venus-mdns-aliases publishes venus-<serial>.local,
    which stays the same when the IP address changes and tells GX devices apart.
    """
    try:
        [host] = await avahi_call(avahi, "/", "Server", "GetHostNameFqdn")
    except RuntimeError as e:  # avahi isn't running, as in a container
        log.warning("No mDNS: %s", e)
        return None
    if MDNS_ALIASES.exists() and SERIAL_FILE.exists():
        serial = SERIAL_FILE.read_text().strip()
        # The same check as venus-mdns-aliases, which publishes nothing otherwise.
        if re.fullmatch(r"hq[0-9a-z]{9}", serial, re.IGNORECASE):
            return f"venus-{serial.lower()}.local"
    return host


async def advertise(avahi, host, port, pairing_url):
    """Publish the S2 Connect service through avahi, for as long as the bus connection lasts."""
    [group] = await avahi_call(avahi, "/", "Server", "EntryGroupNew")
    # TXT key txtver as in the specification's table, not txtvers as in its example:
    # s2-rust requires txtver.
    txt = {"txtver": "1", "deployment": "LAN", "pairingUrl": pairing_url, "longpollingUrl": pairing_url}

    async def add(name):
        # Any interface and protocol, default domain.
        service = [-1, -1, 0, name, "_s2connect._tcp", ""]
        # On avahi's own host name, which venus-<serial> is an alias of.
        await avahi_call(avahi, group, "EntryGroup", "AddService", "iiussssqaay",
                         service + ["", port, [f"{k}={v}".encode() for k, v in txt.items()]])
        await avahi_call(avahi, group, "EntryGroup", "AddServiceSubtype", "iiussss",
                         service + ["_cem._sub._s2connect._tcp"])

    # The specification names the service after the host.
    name = host.removesuffix(".local")
    try:
        await add(name)
    except RuntimeError as e:
        if "CollisionError" not in str(e):
            raise
        name = f"{name}-{port}"  # another bridge on this host has the name
        await add(name)
    await avahi_call(avahi, group, "EntryGroup", "Commit")
    log.info("Advertised over mDNS as %s._s2connect._tcp", name)


async def browse_rms(avahi, found):
    """Keep in found, by name, the pairing URLs of the RMs with a pairing server that avahi sees."""
    # Prepare, in avahi 0.8 and later, lets the signals be matched before Start sends them.
    [browser] = await avahi_call(avahi, "/", "Server2", "ServiceBrowserPrepare", "iissu",
                                 [-1, -1, "_rm._sub._s2connect._tcp", "", 0])
    resolving = set()

    async def resolve(interface, protocol, name, domain):
        try:
            reply = await avahi_call(avahi, "/", "Server", "ResolveService", "iisssiu",
                                     [interface, protocol, name, "_s2connect._tcp", domain, -1, 0])
        except Exception as e:
            log.warning("RM %s: %s", name, e)
            return
        txt = dict(bytes(item).decode().partition("=")[::2] for item in reply[9])
        if "pairingUrl" in txt:
            log.info("Found RM %s, pairing URL %s", name, txt["pairingUrl"])
            found[name] = txt["pairingUrl"]

    def on_message(msg):
        if msg.path != browser or msg.member not in ("ItemNew", "ItemRemove"):
            return
        # avahi reports an RM once per interface and protocol.
        interface, protocol, name, _, domain, _ = msg.body
        if msg.member == "ItemNew":
            task = asyncio.create_task(resolve(interface, protocol, name, domain))
            resolving.add(task)
            task.add_done_callback(resolving.discard)
        else:
            found.pop(name, None)

    avahi.add_message_handler(on_message)
    await avahi.call(Message(destination="org.freedesktop.DBus", path="/org/freedesktop/DBus",
                             interface="org.freedesktop.DBus", member="AddMatch", signature="s",
                             body=[f"type='signal',sender='org.freedesktop.Avahi',path='{browser}'"]))
    await avahi_call(avahi, browser, "ServiceBrowser", "Start")


def print_pairing_info(info):
    print(f"Pairing URL {info.pairingUrl}, pairing code {info.token}, valid until {info.validUntil.astimezone():%H:%M:%S}")


def hmac_response(challenge, token, server_fingerprint):
    """S2 Connect's challenge response between two LAN nodes."""
    return hmac.digest(base64.b64decode(challenge), token.encode() + server_fingerprint, hashlib.sha256)


async def peer_fingerprint(url):
    """The SHA256 fingerprint of the certificate the server at url shows, not yet trusted."""
    url = yarl.URL(url)
    return fingerprint(await asyncio.to_thread(ssl.get_server_certificate, (url.host, url.port), timeout=10))


async def pair_with_rm(ctx, pairing_url, pairing_code, session_url, root_fingerprint):
    """Pair, as client, with an RM that runs a pairing server.

    Between two LAN nodes the CEM is the communication server, so the bridge
    hands the RM an access token for its own initiateSession, as if the RM had
    paired with it, and the fingerprint of the root the RM is to pin.
    """
    server = ctx.pairing_server
    alias, _, token = pairing_code.rpartition("-")
    rm_fingerprint = await peer_fingerprint(pairing_url)
    base = pairing_url.rstrip("/") + "/v1"

    async with aiohttp.ClientSession() as http:
        async def post(path, body, attempt_id=None):
            headers = {"Authorization": f"Bearer {attempt_id}"} if attempt_id else {}
            # Not trusted yet: the challenge response below proves it belongs to the RM that has the token.
            async with http.post(f"{base}/{path}", json=body, headers=headers, ssl=aiohttp.Fingerprint(rm_fingerprint)) as r:
                if r.status >= 300:
                    raise RuntimeError(f"{path}: {r.status} {await r.text()}")
                return await r.json() if r.status == 200 else None

        challenge = server.generate_hmac_challenge()
        reply = await post("requestPairing", {
            "clientNodeDescription": server.node_description.model_dump(mode="json", exclude_none=True),
            "clientEndpointDescription": server.endpoint_description.model_dump(mode="json", exclude_none=True),
            **({"nodeIdAlias": alias} if alias else {}),
            "supportedCommunicationProtocols": ["WebSocket"],
            "supportedS2MessageVersions": server.supported_s2_message_versions,
            "supportedHmacHashingAlgorithms": ["SHA256"],
            "clientHmacChallenge": challenge,
        })
        attempt_id = reply["pairingAttemptId"]
        if not hmac.compare_digest(base64.b64decode(reply["clientHmacChallengeResponse"]),
                                   hmac_response(challenge, token, rm_fingerprint)):
            await post("finalizePairing", {"success": False}, attempt_id)
            raise RuntimeError("wrong pairing code")
        rm = S2NodeDescription(**reply["serverNodeDescription"])

        access_token = Token.access_token()
        details = {"initiateSessionUrl": session_url, "accessToken": access_token.value,
                   "certificateFingerprint": {"SHA256": root_fingerprint.hex()}}
        response = base64.b64encode(hmac_response(reply["serverHmacChallenge"], token, rm_fingerprint)).decode()
        # The OpenAPI file nests the details, the text of the specification and s2_cem_lib don't.
        await post("postConnectionDetails", {"serverHmacChallengeResponse": response, "connectionDetails": details, **details},
                   attempt_id)
        # Paired before finalizePairing, which lets the RM call initiateSession.
        previous = server.paired_nodes.get(rm.id)
        server.paired_nodes[rm.id] = _PairedNode(access_token, rm, rm.id,
                                                 certificate_fingerprint=server.certificate_fingerprint)
        try:
            await post("finalizePairing", {"success": True}, attempt_id)
        except Exception:
            server.paired_nodes.pop(rm.id, None)
            if previous:
                server.paired_nodes[rm.id] = previous
            raise
    await save_paired_nodes(ctx.persistence, server)
    return rm


HELP = """\
Commands:
  rms                  the RMs found by mDNS, and the paired RMs
  pair <name> <code>   pair with an RM found by mDNS, or at a pairing URL, with the pairing code it shows
  unpair <node id>     forget a paired RM and close its connection
  code                 a new pairing code to enter in an RM, and the pairing URL
  status               whether a CEM is on D-Bus and an RM is connected
  help, quit"""


class Console:
    """The bridge's command prompt."""

    def __init__(self, ctx, bridge, pairing_url, session_url, root_fingerprint, found):
        self.ctx = ctx
        self.bridge = bridge
        self.pairing_url = pairing_url
        self.session_url = session_url
        self.root_fingerprint = root_fingerprint
        self.found = found  # name: pairing URL, of the RMs with a pairing server
        self.quit = asyncio.Event()

    def prompt(self, loop):
        """Read commands from stdin; runs in a thread of its own, as input() blocks."""
        import readline  # noqa: F401  line editing and history; without it, input() keeps the bridge from exiting
        interactive = sys.stdin.isatty()
        if interactive:
            print(HELP)
        while True:
            try:
                line = input("s2connect> " if interactive else "")
            except EOFError:
                if not interactive:
                    return  # the piped commands are done, the bridge goes on
                break
            if line.strip() == "quit":
                break
            asyncio.run_coroutine_threadsafe(self.run_command(line), loop).result()
        loop.call_soon_threadsafe(self.quit.set)

    async def run_command(self, line):
        server = self.ctx.pairing_server
        cmd, *params = line.split() or [""]
        try:
            if cmd == "rms":
                for name, url in self.found.items():
                    print(f"found   {name}  {url}")
                for node_id, node in server.paired_nodes.items():
                    state = "connected" if node_id in server.active_connections else "not connected"
                    print(f"paired  {node_id}  {node.node_description.brand} {node.node_description.modelName}  {state}")
            elif cmd == "pair" and len(params) == 2:
                name, code = params
                url = self.found.get(name, name if name.startswith("https://") else None)
                if url is None:
                    print(f"No RM {name} found; see `rms`")
                    return
                rm = await pair_with_rm(self.ctx, url, code, self.session_url, self.root_fingerprint)
                print(f"Paired with {name}: {rm.brand} {rm.modelName}, node {rm.id}")
            elif cmd == "unpair" and len(params) == 1:
                node_id = uuid.UUID(params[0])
                if node_id not in server.paired_nodes:
                    print(f"No RM {node_id} paired; see `rms`")
                    return
                ws = server.unpair_node(node_id)
                await save_paired_nodes(self.ctx.persistence, server)
                if ws is not None:
                    await ws.close()
                print(f"Unpaired {params[0]}")
            elif cmd == "code":
                print_pairing_info(server.generate_pairing_info(self.pairing_url))
            elif cmd == "status":
                print(f"CEM on D-Bus: {'yes' if self.bridge.item.is_connected else 'no'}, "
                      f"RM connected: {'yes' if self.bridge.ws is not None else 'no'}")
            elif cmd:
                print(HELP)
        except Exception as e:  # report and stay at the prompt
            print(f"{cmd} failed: {e!r}")


async def pair_polling_rms(server, rm_code, asked):
    """Ask each RM that long-polls, and has no pairing yet, to pair with the code it shows.

    asked holds the RMs that were asked and haven't paired since, so that with
    a wrong code an RM is asked only once. Pairing takes an RM out of asked, so
    that it is asked again after an unpair.
    """
    token = rm_code.rpartition("-")[2]
    while True:
        # An RM that failed to pair reports why.
        for node_id in list(server.longpoll_errors):
            log.warning("RM %s did not pair: %s", node_id, server.longpoll_errors.pop(node_id))
        # Only the waiting polls name every RM: longpoll_nodes lacks those that sent no description.
        for node_id in server._longpoll_events.keys() - server.paired_nodes.keys() - asked:
            if server.initiate_pairing(node_id, token):
                log.info("Asked RM %s to pair", node_id)
                asked.add(node_id)
        await asyncio.sleep(1)


async def run(item, port, host, rm_code, avahi):
    """Run the S2 Connect HTTPS and WebSocket server, bridged to item, and its prompt, until the user quits.

    avahi is a connection to the D-Bus that avahi is on, or None for no mDNS.
    """
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")

    mdns = avahi and await mdns_host(avahi)
    host = host or mdns or local_ip()
    cert, key, root = make_certificate(host)
    ssl_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ssl_ctx.load_cert_chain(cert, key)
    base_url = f"https://{host}:{port}"
    pairing_url = f"{base_url}{S2_PAIRING_PATH}/"
    root_fingerprint = fingerprint(root.read_text())

    log_host = LogHost()
    engine = S2CemApp(
        # Derived from the root certificate and the port, so the node keeps its ID across restarts,
        # and two bridges on one host, which share the root, have an ID each.
        S2NodeDescription(id=uuid.uuid5(uuid.NAMESPACE_OID, f"{root_fingerprint.hex()}:{port}"),
                          brand="Victron Energy", type="CEM", modelName="Venus OS", role=Role.CEM),
        persistence=FilePersistence(STATE_DIR / f"pairings-{port}.json"),
        event_bus=log_host, host_env=log_host, scheduler=log_host,
        endpoint_description=EndpointDescription(deployment=Deployment.LAN),
        supported_communication_protocols=[CommunicationProtocol.WEBSOCKET],
        supported_s2_message_versions=[S2_VERSION],
        # The pairing challenge uses the certificate the server shows, the leaf.
        certificate_fingerprint=fingerprint(cert.read_text()),
    )
    await engine.start()

    app = web.Application(middlewares=[admit_session, prove_pairing])
    app["s2_ctx"] = engine.context
    app["unproven"] = {}
    app["proving"] = asyncio.Lock()
    app["asked"] = set()  # by pair_polling_rms
    app["bridge"] = bridge = Bridge(item)
    app.router.add_view(S2_WS_PATH, BridgeWebSocketView)
    for path, view in get_pairing_views() + get_connection_views():
        app.router.add_view(path, view)
        app.router.add_view(path + "/", view)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, port=port, ssl_context=ssl_ctx).start()

    tasks = [asyncio.create_task(bridge.close_when_cem_leaves())]
    server = engine.pairing_server
    if rm_code:
        tasks.append(asyncio.create_task(pair_polling_rms(server, rm_code, app["asked"])))
    print_pairing_info(server.generate_pairing_info(pairing_url))

    found = {}
    console = Console(engine.context, bridge, pairing_url, f"{base_url}{S2_CONNECTION_PATH}/", root_fingerprint, found)
    if mdns:
        await advertise(avahi, host, port, pairing_url)
        await browse_rms(avahi, found)
    # In the background, input() would stop the whole bridge with SIGTTIN.
    try:
        prompt = not sys.stdin.isatty() or os.tcgetpgrp(sys.stdin.fileno()) == os.getpgrp()
    except (AttributeError, OSError):  # no stdin, or not the controlling terminal, as under setsid
        prompt = False
    if prompt:
        if sys.stdin.isatty():
            # readline, reading in the prompt's thread, would leave the terminal without
            # echo when the bridge ends in another way than quit; also at SIGTERM.
            atexit.register(termios.tcsetattr, sys.stdin, termios.TCSADRAIN, termios.tcgetattr(sys.stdin))
            # Exit from the event loop: raised within a library's code, SystemExit
            # can be caught there and leave the bridge running.
            asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, sys.exit, 128 + signal.SIGTERM)
        threading.Thread(target=console.prompt, args=(asyncio.get_running_loop(),), daemon=True).start()
    else:
        log.info("In the background: no prompt")
    tasks.append(asyncio.create_task(console.quit.wait()))
    done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    await done.pop()  # raises what ended it, if anything
