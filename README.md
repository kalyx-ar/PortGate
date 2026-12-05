# PortGate

PortGate abre puertos serie y TCP en un agente y los pone a disposición de controladores remotos. El agente arbitra el acceso y conserva el control del dispositivo. El cliente .NET descubre y administra agentes y entrega un Stream de bytes durante la tenencia del puerto.

- [PortGate.Server](src/PortGate.Server/) contiene el agente C++17, el arbitraje, el controlador COM virtual experimental y sus pruebas.
- [PortGate.Client](src/PortGate.Client/) es el SDK .NET 10 con Link, descubrimiento y administración. Consume únicamente la biblioteca base de .NET.
- [Link v1](spec/link-v1.md), [Admin v1](spec/admin-v1.md) y los [vectores](conformance/link-v1/vectors.txt) son las referencias del protocolo de PortGate.
- [ASTM](https://github.com/kalyx-ar/ASTM) interpreta los protocolos de los instrumentos. Su adaptador Astm.Transport.PortGate consume el SDK.

## Compilación

Con CMake y un compilador C++17, desde la raíz:

    cmake -S . -B build/win-x64
    cmake --build build/win-x64 --config Release
    ctest --test-dir build/win-x64 -C Release --output-on-failure

El agente para Windows con generador multiproyecto queda en build/win-x64/src/PortGate.Server/Release/portgate.exe. El TLS nativo usa Mbed TLS 4.1.1, con SHA-256 fijado en la configuración de CMake.

Con .NET 10:

    dotnet build PortGate.slnx -c Release

Para firmar el ensamblado con Strong Name, pasar la ruta de la clave de la distribución con -p:PortGateStrongNameKeyFile=<ruta>. El repositorio no contiene claves de firma.

La extracción conserva el historial del agente nativo. El servidor conserva su versión 0.5.0 y el SDK independiente comienza en 0.7.0-preview.1. El protocolo de comunicación continúa en Link v1 y Admin v1.
