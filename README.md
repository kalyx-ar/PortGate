# PortGate

PortGate abre puertos serie y TCP en un agente y los pone a disposición de controladores remotos. El agente arbitra el acceso y conserva el control del dispositivo. El cliente .NET descubre y administra agentes y entrega un Stream de bytes durante la tenencia del puerto.

- [PortGate.Server](src/PortGate.Server/) contiene el agente C++17, el arbitraje, el controlador COM virtual experimental y sus pruebas.
- [PortGate.Client](src/PortGate.Client/) es el SDK .NET 10 con Link, descubrimiento y administración. Consume únicamente la biblioteca base de .NET.
- [Link v1](spec/link-v1.md), [Admin v1](spec/admin-v1.md) y los [vectores](conformance/link-v1/vectors.txt) son las referencias del protocolo de PortGate.
- [ASTM](https://github.com/kalyx-ar/ASTM) interpreta los protocolos de los instrumentos. Su adaptador Astm.Transport.PortGate consume el SDK.

## Compilación

Con CMake y un compilador C++17, desde la raíz:

    cmake -S . -B .build/native/win-x64
    cmake --build .build/native/win-x64 --config Release
    ctest --test-dir .build/native/win-x64 -C Release --output-on-failure

El agente para Windows con generador multiproyecto queda en .build/native/win-x64/src/PortGate.Server/Release/portgate.exe. El TLS nativo usa Mbed TLS 4.1.1, con SHA-256 fijado en la configuración de CMake.

Con .NET 10:

    dotnet build PortGate.slnx -c Release

Todo lo compilado queda bajo .build/: bin/ y obj/ por proyecto, package/ para los paquetes y native/ para el agente. Quien aloja PortGate puede mover esa raíz con -p:PortGateBuildRoot=<ruta>.

Para firmar el ensamblado con Strong Name, pasar la ruta de la clave de la distribución con -p:PortGateStrongNameKeyFile=<ruta>. El repositorio no contiene claves de firma.

La extracción conserva el historial del agente nativo. El servidor conserva su versión 0.5.0 y el SDK independiente comienza en 0.7.0-preview.1. El protocolo de comunicación continúa en Link v1 y Admin v1.

## Capa postcuántica de Link

Sobre TLS, el agente y el SDK agregan una capa interna ML-KEM-768 (mlkem-native v2.1.0, fijado por commit en CMake). El agente la anuncia en el campo 6 del Hello; el controlador envía PqOffer antes de su Hello y, desde PqAccept, cada unidad viaja cifrada con AES-256-GCM bajo claves derivadas del secreto ML-KEM. Así el canal combina el intercambio clásico de TLS con uno postcuántico.

En el SDK, PortGateOptions.PostQuantum vale Prefer (usa la capa si el agente la anuncia), Require (rechaza agentes sin capa) u Off. PortGateChannel.Protection informa Plain, Classic o Hybrid. La compilación nativa se controla con -DPORTGATE_ENABLE_PQ=ON|OFF y se desactiva sin TLS o en el perfil XP. Los detalles del protocolo están en spec/link-v1.md y los vectores en conformance/link-v1/pq-vectors.txt.

Pendiente: las conexiones iniciadas por el agente y el endpoint Admin siguen sólo con TLS.

## Prueba de latencia de Link

El SDK puede medir la ida y vuelta entre un controlador y el agente antes de solicitar un puerto. Usa el endpoint Link del agente y su configuración TCP/TLS, incluso mientras otro controlador tiene el puerto.

```csharp
using PortGate.Client;

var agent = new PortGateEndpoint("127.0.0.1", 28241);
var report = await PortGateLatency.MeasureAsync(agent, "controller-id", PortGateLatencyMode.Quick);
Console.WriteLine($"p50={report.Median?.TotalMilliseconds} ms, p95={report.P95?.TotalMilliseconds} ms");
Console.WriteLine($"Sin respuesta: {report.TimedOut}/{report.RoundTrips.Count}");
```

- Quick hace 3 solicitudes consecutivas, con 500 ms de espera por respuesta.
- Extended hace 40 solicitudes, con una pausa de 250 ms entre muestras y hasta 2 segundos de espera por respuesta. En un enlace sano dura aproximadamente 10 segundos.
- La sobrecarga por cantidad de muestras permite personalizar la espera y la pausa entre intentos.

Usá el host y puerto Link de la instalación. Si el agente usa TLS, completá PortGateEndpoint.Tls con la validación y el certificado de cliente correspondientes. Cada intento registra un RTT o un tiempo agotado. Los percentiles usan sólo las respuestas recibidas. Un agente anterior que no anuncia la capacidad devuelve PORTGATE-LATENCY-UNSUPPORTED en el SDK.

El RTT de Link cubre la conexión con el agente. Para decidir si una operación de instrumento es viable, el anfitrión puede contrastar esta medición y la cantidad de tiempos agotados con el presupuesto del perfil. La comprobación con interpretación usa una consulta segura documentada para ese instrumento y mide hasta su respuesta válida. Los perfiles de sólo recepción requieren observar su tráfico o usar un simulador para esa segunda comprobación.
