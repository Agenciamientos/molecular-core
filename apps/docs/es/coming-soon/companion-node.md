# Próximamente: Nodo Compañero de Sincronización

> **Estado:** Planificado (Etapa 12) — aún no publicado.

Hoy los Archivos P2P viven dentro del **Disco P2P del Navegador**, lo que significa que solo se comparten mientras una pestaña del navegador está abierta y dentro de los límites de almacenamiento del navegador.

El **Nodo Compañero de Sincronización** será un demonio ligero opcional para escritorio o CLI que podrás ejecutar en tu computadora, laptop o un servidor pequeño (como una Raspberry Pi) para potenciar tus Espacios.

## Qué permitirá

- **Compartición P2P 24/7:** Mantén los archivos de tu Espacio Personal y Espacios Grupales disponibles todo el día, incluso con tu teléfono y navegador cerrados.
- **Carpetas locales grandes (100 GB+):** Mapea cualquier Espacio directamente a una carpeta normal de tu computadora con cuotas de disco configurables.
- **Modos de sincronización flexibles por carpeta:**
  - *Sincronización bidireccional completa* (como un Syncthing/Dropbox privado y soberano entre tus dispositivos y Espacios)
  - *Solo recepción / Respaldo* (archiva automáticamente los archivos del Espacio en tu disco local)
  - *Solo envío* (publica archivos desde una carpeta local hacia un Espacio)
- **Instantáneas automáticas:** Copias locales deduplicadas cada hora, día y semana para restaurar archivos modificados o borrados por accidente.
- **Sincronización opcional de Documentos Markdown:** Edita archivos `.md` en tu editor favorito (Obsidian, VS Code, etc.) y sincronízalos con Documentos de Molecular.

::: details Bajo el capó (Arquitectura planificada)
- Demonio independiente en Node 22+ vinculado mediante `device_did` y capacidades UCAN acotadas.
- Habla el mismo protocolo `P2pFileTransport` del navegador sobre Node WebRTC (`werift` / `node-datachannel`) con verificación `node:crypto` SHA-256 en streaming.
- Usa bloques deduplicados direccionados por contenido (`sha256`) para instantáneas (`1h`, `1d`, `1w`) con poda respetuosa de cuota.
- La app web mostrará la disponibilidad de tu nodo compañero en línea junto al uso del Disco P2P del Navegador.
:::
