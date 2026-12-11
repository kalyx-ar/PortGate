# PortGate Link v1

Normative wire format between the PortGate agent and a controller (host). Implemented by `src/PortGate.Server/core` (C++) and `src/PortGate.Client` (.NET). Shared test vectors: `conformance/link-v1/vectors.txt`.

## Unit

Every unit has a 12-byte header, big-endian, followed by `length` payload bytes.

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 2 | magic | `0x41 0x4C` ("AL") |
| 2 | 1 | version | `0x01` |
| 3 | 1 | type | see below |
| 4 | 2 | flags | bit0 payload is CBOR, bit15 critical, others 0 |
| 6 | 2 | channel | 0 = agent control, n = port index (1-based, order of `Capabilities.ports`) |
| 8 | 4 | length | ≤ `maxUnitBytes` announced in `Hello` (default 65536) |

A receiver validates magic, version and length **before** allocating. An unknown type without bit15 is ignored; with bit15 it closes the connection after `Error`.

## Types and CBOR maps

CBOR (RFC 8949) with deterministic encoding: definite lengths, shortest integer encoding, map keys are small unsigned integers in ascending order. Unknown keys are ignored.

| Type | Name | Direction | Map |
|---|---|---|---|
| 0x01 | Hello | both | 0 version uint, 1 role tstr (`agent`/`controller`), 2 id tstr, 3 agentEpoch bstr(16) (agent), 4 platform tstr, 5 maxUnitBytes uint, 6 postQuantum uint (agent, optional: 1 = ML-KEM-768 layer accepted on this connection) |
| 0x08 | PqOffer | host → agent | 0 suite uint (1), 1 encapsulationKey bstr(1184) — before the controller's Hello, see § Post-quantum layer |
| 0x09 | PqAccept | agent → host | 0 suite uint (1), 1 ciphertext bstr(1088); every later unit travels in the layer |
| 0x02 | Capabilities | agent → host | 0 ports: array of {0 portId tstr, 1 instrumentId tstr, 2 ownership uint (0 none, 1 advisory, 2 enforced), 3 traceCapture uint (0 none, 1 ram, 2 durable), 4 serialSignals bool, 5 maxRecordBytes uint, 6 queuedAcquisition bool, 7 device map in force (spec/admin-v1.md § Configuration map), so a controller can compare serial settings}, 1 observerSoftKill bool, 2 latencyProbe bool (optional) |
| 0x10 | Acquire | host → agent | 0 requestId uint, 1 priority int, 2 deadlineMs uint |
| 0x11 | Queued | agent → host | 0 requestId uint, 1 position uint |
| 0x12 | Granted | agent → host | 0 requestId uint, 1 generation uint, 2 transferId bstr(16), 3 leaseMs uint, 4 pendingTxBytes uint, 5 uncertainTx bool, 6 unownedRxBytes uint |
| 0x13 | Denied | agent → host | 0 requestId uint, 1 code tstr |
| 0x14 | Renew | host → agent | 0 requestId uint, 1 generation uint (answered with Granted, same generation) |
| 0x15 | Release | host → agent | 1 generation uint |
| 0x16 | Revoked | agent → host | 1 generation uint, 2 code tstr |
| 0x18 | ConfirmTransfer | host → agent | 1 generation uint, 2 transferId bstr(16) (opens write admission) |
| 0x20 | SerialData | both | binary, not CBOR: seq u64, offset u64, generation u32, then raw bytes |
| 0x21 | WriteStatus | agent → host | 0 seq uint, 1 accepted uint, 2 written uint, 3 result uint (0 completed, 1 partial, 2 unknown, 3 rejected), 4 code tstr |
| 0x22 | PortEvent | agent → host | 0 kind uint (0 opened, 1 closed, 2 faulted, 3 overflow, 4 discontinuity), 1 code tstr, 2 detail tstr |
| 0x24 | ObservedData | agent → observer | binary, not CBOR: seq u64, offset u64, generation u32, direction u8 (0 instrument → host, 1 host → instrument), then raw bytes (shared ports only; a jump in seq means discarded copies) |
| 0x25 | PortState | agent → observer | see spec/admin-v1.md § Semaphore extensions |
| 0x7C | LatencyProbe | host → agent | 0 requestId uint, nonzero |
| 0x7D | LatencyReply | agent → host | 0 requestId uint, echoed from LatencyProbe |
| 0x7E | Heartbeat | both | 0 monotonicMs uint |
| 0x7F | Error | both | 0 code tstr, 1 requestId uint, 2 detail tstr |

Observers enable themselves with `Observe`/`ObserveResult` (0x30/0x31, spec/admin-v1.md § Semaphore extensions) and receive `PortState`, plus `ObservedData` on shared ports. `traceCapture` is 2 on ports with sealed capture and 0 otherwise; the capture is read through administration (spec/admin-v1.md § Sealed capture). Connections opened by the agent toward the server (agent-initiated mode) carry the same units: see spec/admin-v1.md § Agent-initiated connections.

## Rules

1. The agent sends `Hello` and `Capabilities` on accept. The controller answers `Hello` with its `controllerId` before any other unit.
2. A controller may write only after `Granted` **and** `ConfirmTransfer` with the same generation and transferId.
3. Every `SerialData` from the host carries the generation; the agent answers each with `WriteStatus`. A write with a stale generation, from a connection that is not the owner, or before `ConfirmTransfer`, is `rejected` and no byte reaches the port.
4. A lease not renewed within `leaseMs` expires; the agent sends `Revoked` and grants the next queued request (priority, then FIFO). The priority never preempts a valid owner.
5. Bytes received from the port while no controller owns it are counted (and discarded in v1); the next `Granted` reports them in `unownedRxBytes`.
6. A new agent start produces a new `agentEpoch`; generations restart and leases of a previous epoch are invalid.
7. `seq` and `offset` are per port and per direction since agent start.

## Link latency

When Capabilities field 2 is true, a controller may send LatencyProbe on network control channel 0 after its Hello meets the agent's normal authorization checks. The agent echoes the request ID once in LatencyReply on channel 0. The probe leaves port ownership and device I/O untouched. A missing capability means the agent does not support the probe. Heartbeat retains its existing behavior.

The controller measures round-trip time with its own monotonic clock and matches replies by ID. TCP connection and TLS setup occur before sampling. A timed-out request stays timed out if its reply arrives during a later sample.

## Security

`Plain` mode carries the `controllerId` from `Hello` without authentication; it is accepted only when listed in the port configuration and must be used only on trusted networks.

`Tls` mode (Mbed TLS 4.1 LTS in PortGate) requires TLS 1.2 or 1.3 (`minimumVersion` may force 1.3) and, by default, a client certificate that chains to `clientCa`. The `controllerId` of `Hello` must equal the certificate subject CN, or the certificate SHA-256 (DER) must equal the `certificateSha256` configured for that controller; otherwise the agent answers `Error` `PORTGATE-IDENTITY-MISMATCH` and closes. A `Tls` endpoint never falls back to plain text, and an agent built without TLS refuses to start such an endpoint.


## Post-quantum layer (EDC #712, PortGate #3)

A TLS endpoint can add a second, post-quantum protection inside TLS. TLS (ECDHE) and the layer must both be broken to read the traffic, so a recording made today stays closed to a future quantum computer. The layer uses ML-KEM-768 (FIPS 203, [mlkem-native](https://github.com/pq-code-package/mlkem-native) v2.1.0 in the agent), HKDF-SHA256 and AES-256-GCM.

**When it is offered:**

- The agent offers the layer only on dialed Link connections over TLS, and only when it was built with the layer (not in Windows XP builds).
- It says so in its `Hello` with field 6 = 1.
- Agent-initiated connections, the administration endpoint and `Plain` mode do not offer it.

**Negotiation:**

1. The agent sends `Hello` and `Capabilities` as always, in TLS only.
2. A controller that wants the layer reads the agent `Hello`. If field 6 is 1, it sends `PqOffer` on channel 0, **before its own `Hello`**, with a fresh ML-KEM-768 encapsulation key. It then sends nothing more until `PqAccept`.
3. The agent checks the key (FIPS 203 modulus check), encapsulates and answers `PqAccept` with the ciphertext.
4. From the byte after `PqAccept` (agent → controller), and from the first byte the controller sends after receiving it, every byte of the connection travels in records.

**Refusals:** a second `PqOffer`, one after `Hello` or one on another channel gets `Error` `PORTGATE-PQ-LATE`. A malformed key or an unknown suite gets `PORTGATE-PQ-BAD-OFFER`. An offer where the layer is not offered gets `PORTGATE-PQ-UNAVAILABLE`. All of them close the connection.

**Compatibility:** a controller that does not ask keeps the earlier handshake. Field 6 is an unknown key for it, and it is ignored.

**Keys:**

- `salt = SHA-256("portgate-pq/1" ‖ agentEpoch ‖ encapsulationKey ‖ ciphertext)`.
- `kC2A = HKDF-SHA256(ikm = shared secret, salt, info = "portgate-pq/1 controller->agent", 32)`.
- `kA2C`: the same with `info = "portgate-pq/1 agent->controller"`.

**Records:**

- Format: `length` (4 bytes, big-endian, of ciphertext and tag), then the ciphertext and the 16-byte tag.
- Size: the plaintext is 1 to 16384 bytes. A larger write is split into several records.
- AES-256-GCM:
  - key `kC2A` (direction 0) or `kA2C` (direction 1);
  - nonce = 4 zero bytes ‖ sequence (8 bytes, big-endian), counting the records of that direction from 0;
  - associated data = `"portgate-pq/1"` ‖ direction (1 byte) ‖ `length` (4 bytes).
- Errors: a record that does not authenticate, is out of range or would reuse a sequence closes the connection.

**What stays outside the layer:** the agent's `Hello` and `Capabilities` (identity, platform and ports) travel protected by TLS only. Serial data, observations, events and the controller's identity travel in the layer.

**Vectors:** `conformance/link-v1/pq-vectors.txt`, checked by the native tests and by the .NET SDK.

**SDK:**

- `PortGateOptions.PostQuantum`:
  - `Prefer` (default) uses the layer when the agent offers it and the platform has ML-KEM: Windows 11 24H2 or later, or Linux with OpenSSL 3.5 or later;
  - `Require` refuses the connection otherwise (`PORTGATE-CH-PQ-REQUIRED`);
  - `Off` never uses it.
- `PortGateChannel.Protection` says `Plain`, `Classic` or `Hybrid`.
## COM virtual y soft kill switch por observador (PortGate 0.5, EDC #404)

SerialData conserva exclusivamente los bytes del dispositivo. Capabilities agrega 1 observerSoftKill=true; cada puerto lleva 8 nombre VCOM y 9 guarda ms. Los identificadores 0x27/0x28 del intérprete retirado quedan reservados y no se reutilizan.

| Tipo | Nombre | Dirección | Campos CBOR |
|---|---|---|---|
| 0x26 | RetirementNotice | agente → dueño de red | Aviso cooperativo administrativo existente; ignorado por el VCOM. |
| 0x29 | SoftKillSwitch | observador → agente | 0 requestId, 1 época bytes[16], 2 generación, 3 siguiente secuencia observada, 4 conoce protocolo bool, 5 listo bool, 6 texto exacto no_pending_operations, 7 motivo opcional (hasta 500 bytes) |
| 0x2A | SoftKillResult | agente → observador | 0 requestId, 1 transferred bool, 2 código, 3 pending/completed; 4 guarda ms en respuesta inicial |
| 0x2B | CancelSoftKill | observador → agente | 1 requestId del intento a cancelar; sólo puede cancelar su propio intento |
| 0x2C | PauseVirtualCom | agente → frontend local | 0 token interno único, 1 generación |
| 0x2D | VirtualComPaused | frontend local → agente | 0 token, 1 generación, 2 estado aplicado bool |
| 0x2E | ResumeVirtualCom | agente → frontend local | 0 token, 1 generación; cancela una pausa no transferida si la tenencia sigue vigente |

El observador debe estar en cola y leyendo el flujo autorizado de un puerto compartido. No se crea derecho de soft ni se exige el de hard. Época/generación/siguiente secuencia se comparan con el flujo actual; una pérdida de copias desde Observe rechaza la declaración hasta que el observador resincronice su protocolo y renueve Observe. PortState agrega 8 siguiente secuencia como snapshot al suscribirse/renovar o cambiar el semáforo; no anuncia eventos nuevos sólo por cambiar ese contador.

Guarda opcional: configuración de puerto clave 12, 5000 ms predeterminados, cero desactiva la espera. Cualquier RX/TX cancela, sin rearme ni reintento. La admisión se coordina al pausar; la respuesta interna confirma que el frontend aplicó la desconexión antes de transferir a ese solicitante exacto con generación nueva. El legacy nunca recibe controles Link ni debe enviar un acuse de PortGate. El dispositivo físico no se cierra ni recibe avisos/señales sintéticos.

Las respuestas terminales de intentos aceptados se conservan en una caché de hasta 64 entradas por puerto, identificadas por conexión/ID y limitada a la época del agente. Repetir el ID de un intento pendiente no rearma la guarda; repetir uno terminado devuelve su resultado mientras siga en caché. La desconexión del solicitante cancela antes del corte. Un token atrasado del frontend no puede completar otro intento. Timeout técnico del frontend cancela; jamás se convierte en hard.

El frontend sigue el semáforo tras la cesión: al quedar libre solicita otra tenencia si el handle legacy permanece abierto. Una lectura en espera no impide el corte y no se interpreta el protocolo. No hay IOCTL propietario del legacy ni perfiles de finalización en el driver. Firma/instalación y compatibilidad real pendientes en EDC #408; XP no ofrece COM virtual.
