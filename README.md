# Venus S2 Tools

Command line tools for Victron S2 over D-Bus communication.

1. `s2-cem-cli.py` - Interactive command line tool to connect to S2 Resource Manager using Victron S2 over D-Bus communication.
1. `s2-sniffer.py` - Passive listener for all S2 messages on D-Bus.
1. `s2-dbus-ws-bridge.py` - Bridge between Victron S2 over D-Bus and S2 over WebSocket.
1. `dbus-spy` - Debug tool to inspect all Victron D-Bus services.

A docker image can be built with the tools included + either a D-Bus bus running or connecting to the bus of a GX device.

## Install on a GX

To install the tools in `/data/venus-s2-tools`, or update them there, run on the GX:

```bash
curl -fsSL https://raw.githubusercontent.com/victronenergy/venus-s2-tools/main/install.sh | sh
```

Add `-s <branch, tag or commit>` after `sh` for another version than main. `VERSION` in that folder holds the commit installed. Files of your own in that folder stay, except in `ext`.

## s2-cem-cli.py

Interactive command line tool to connect to S2 Resource Manager using Victron S2 over D-Bus communication.

### What it does

- Scans D-Bus for services exposing `/S2/0/Rm`
- Lets you select a service
- Connects through `com.victronenergy.S2`
- Performs the S2 handshake using `s2python`
- Reads `ResourceManagerDetails`
- Lets you select one of the offered control types
- For OMBC:
  - Waits for `OMBC.SystemDescription` and `OMBC.Status`
  - Prints the reported status
  - Shows reachable transitions from the current operation mode
  - Highlights transitions with `abnormal_condition_only=True`
  - Sends `OMBC.Instruction` with `abnormal_condition=True` for those transitions
  - Instructs any mode ahead of time, with an `execution_time` a number of seconds from now
- For PEBC:
  - Waits for `PEBC.PowerConstraints` and prints the allowed limit ranges
  - Builds a power envelope from your limits and durations and sends it as `PEBC.Instruction`,
    now or ahead of time
  - Sends `abnormal_condition=True` when a limit is only in an `abnormal_condition_only` range
- Prints the id of each instruction it sends, and each `InstructionStatusUpdate` from the RM as it arrives:
  ```
  Instruction 6f1c...e2: reception status OK
  Instruction 6f1c...e2: STARTED
  ```
- Revokes an instruction sent earlier with `RevokeObject`: the menu lists each with its latest status
- Prints a `RevokeObject` from the RM, and drops the `PEBC.PowerConstraints` or `PEBC.EnergyConstraint` it revokes
- Answers a message from the RM that doesn't parse or validate with a `ReceptionStatus` of `INVALID_DATA` or
  `INVALID_MESSAGE`, and prints why

### Requirements

- Python 3.11+
- `s2python`
- either `dbus-fast` or `dbus-next`

### Run

```bash
python3 s2-cem-cli.py
```

Optional flags:

```bash
python3 s2-cem-cli.py --dbus system --filter evcharger --verbose
```

### Notes

- The implementation follows the same S2 message flow used by `venus-opportunity-loads`.
- The tool uses typed `s2python` messages
- Other control types can be selected, but only OMBC and PEBC have an interactive flow.

---

## s2-sniffer.py

Passive listener for all S2 messages on D-Bus. Useful for debugging and monitoring S2 protocol traffic without connecting to a service.

### What it does

- Passively captures both message directions: RM → CEM (signals) and CEM → RM (method calls)
- Displays each message with timestamp, sender, receiver, and S2 JSON payload
- Resolves D-Bus service names correctly (handles transient owner changes on service restart)
- Filters by service name or message type
- Can hide specific message types (e.g., ReceptionStatus, PowerMeasurement) to reduce noise
- Truncates long JSON output to protect terminal scrollback (configurable)
- Optional full-log file to capture complete messages while keeping terminal compact

### Run

```bash
python3 s2-sniffer.py
```

Optional flags:

```bash
python3 s2-sniffer.py --service cem --hide-reception-status --hide-power-measurement
python3 s2-sniffer.py --message-type OMBC --full-log-file messages.log
python3 s2-sniffer.py --dbus session --max-preview-lines 0  # Unlimited JSON per message
```

For scripts, `--json` prints one JSON object per line in place of the output above, and flushes each line:

```json
{"time": "2026-12-10T20:22:54.360+00:00", "event": "MESSAGE", "direction": "CEM_TO_RM", "rm_service": "com.victronenergy.evcharger_cp0", "cem_id": "cem-1", "message_type": "ReceptionStatus", "payload": {"message_type": "ReceptionStatus", "subject_message_id": "8d8e53c9-4cbc-4bd5-9f1f-33d1408e204f", "status": "OK"}}
```

`event` is `MESSAGE`, `CONNECT` (with `keep_alive_interval`), `DISCONNECT_REQUEST`, `DISCONNECT` (with `reason`), `KEEP_ALIVE`, `KEEP_ALIVE_OK` or `KEEP_ALIVE_REJECTED`. The filter flags apply as usual.

In a terminal, the last line shows keys that change the output while the sniffer runs; the flags set their start values:

```
[p]owerMeasurement on [r]eceptionStatus off [k]eepAlive on [t]ype * [s]ervice * [f]ull JSON [c]lear [space] pause, Ctrl+C quit
```

`t` and `s` ask for a filter, as `--message-type` and `--service` do; Enter with nothing typed shows all again. `f` asks for the number of a truncated message, given in its `... more JSON lines hidden` line, and prints it in full. The keys need a terminal on stdin and stdout, and are off with `--json`.

### Notes

- Passive: it never answers the calls it sees, so it is safe next to a live session.
- Requires D-Bus eavesdropping support (may require system policy configuration on some systems).

## s2-dbus-ws-bridge.py

Bridge between Victron S2 over D-Bus and S2 over WebSocket.

### What it does

- Create a D-Bus device service with the `/S2/0/Rm` path, for a CEM on the GX, such as Opportunity Loads, to control the RM
- Create a WebSocket server
- Forward messages between the D-Bus service and a WebSocket connection
- Log all messages with their direction

### Run

Clone this repo with `--recurse-submodules`: the bridge takes aiovelib from `ext`.

```bash
python3 s2-dbus-ws-bridge.py
```

Optional arguments:  
```bash
--dbus session|system
--auth anonymous|external
--port 1234
--type acload|heatpump|evcharger|s2bridge
```

The service is `com.victronenergy.<type>.s2bridge_<port>`, by default an `acload`.
With `--type s2bridge` it is `com.victronenergy.s2bridge.port_<port>`, a type that the CEMs on a GX don't know and leave alone.
`/DeviceInstance` comes from localsettings, read at start; on a bus without localsettings it is 50.
`/Connected` is 1 while an RM is connected. The RM's name, product, serial number and firmware version are those in the `ResourceManagerDetails` it sends to the CEM, and `/Ac/Power` and `/Ac/L<n>/Power` follow its `PowerMeasurement`s, so they stay empty until a CEM is connected.
`/Position` isn't set; Opportunity Loads then takes the load as on AC-in, and leaves it alone while the inverter runs inverter-only.

### S2 Connect

With `--s2connect` the RM pairs and connects as in the
[S2 Connect specification](https://docs.s2standard.org/s2-connect/discovery-pairing-authentication/), over HTTPS and a TLS WebSocket, both on `--port`.
[s2_cem_lib](https://github.com/ElaadNL/resflex-open-s2-hems-connector) does the pairing and session setup.
A pairing code is `[alias-]token`, as in the specification; the bridge's own has no alias.

```bash
--s2connect
--rm-code A0-hp7x9Q      # the pairing code an RM that long-polls shows
--host NAME              # host name in the URLs; default: the mDNS name, else the IP address of the default route
```

At start the bridge prints the pairing URL and a pairing code, valid for 5 minutes, to enter in the RM.

An RM session runs only together with a CEM session on `/S2/0/Rm`, so that both start with a `Handshake`.
The bridge refuses the RM's session (HTTP 503) until a CEM is connected, and ends each session when the other ends;
both are expected to reconnect. One RM at a time: another one is refused while one is connected.
An RM may start without a `Handshake`, as S2 Connect allows; the bridge then sends one to the CEM for it.

On first start the bridge makes a root certificate, which the RM pins at pairing, and a certificate for the host name.
They and the pairings are kept in `~/.local/state/s2-dbus-ws-bridge`, so a paired RM reconnects after a restart.
For two RMs, run two bridges with `--s2connect`, each with a `--port` of its own.

On the local system bus (`--dbus system` and `--auth external`, the defaults), the bridge uses avahi, as on Venus OS:
it advertises itself as `_s2connect._tcp` CEM, finds RMs that run a pairing server,
and uses the mDNS name in its URLs unless `--host` is given; from Venus OS v3.90-beta15 on that name is `venus-<serial>.local`.
Otherwise, or without avahi, it advertises and finds nothing, and the URLs have the IP address.
A second bridge on the same host advertises as `<host>-<port>`.

The bridge has a prompt; type `help` for the commands:

```
s2connect> rms                          # the RMs found by mDNS, and the paired RMs
s2connect> pair heatpump-1234 A0-hp7x9Q # pair with an RM that runs a pairing server, by name or pairing URL
s2connect> code                         # a new pairing code
s2connect> status                       # whether a CEM is on D-Bus and an RM is connected
s2connect> unpair <node id>
```

Commands can also be piped in. Started in the background, the bridge has no prompt.

Besides s2_cem_lib, a submodule in `ext`, it needs `aiohttp` 3.9 or newer and the `openssl` command.
Tested on a GX with Venus OS v3.90-beta15, which has both.
Copy this repo, cloned with `--recurse-submodules`, into `/data`, and run the bridge from there:

```bash
python3 s2-dbus-ws-bridge.py --s2connect
```

## Docker

### Build the docker image

```bash
docker build -t venus-s2-tools-image .
```

### Run the docker image with its own dbus

```bash
docker run -it --rm --name venus-s2-tools -p 8765:8765 venus-s2-tools-image
```

Port 8765 is forwarded to 8765 on the host, to be used with `s2-dbus-ws-bridge.py`.
Adjust if you need a different port.

Run tools with:  
```bash
./s2-cem-cli.py ...
./s2-sniffer.py ...
./s2-dbus-ws-bridge.py ...
dbus-spy
```

### Run the docker image with a tunnel to a GX device

In the GX's settings, set `com.victronenergy.settings/Settings/Services/InsecureDbusOverTcp` to `1`.

```bash
docker run -it --rm --name venus-s2-tools -p 8765:8765 -e DBUS_SYSTEM_BUS_ADDRESS="tcp:host=<gx_ip>,port=78" venus-s2-tools-image
```

Run tools with:
```bash
./s2-cem-cli.py --auth anonymous ...
./s2-sniffer.py --auth anonymous ...
./s2-dbus-ws-bridge.py --auth anonymous ...
dbus-spy
```

### Opening another shell

```bash
docker exec -it venus-s2-tools bash
```