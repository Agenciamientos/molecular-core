# Archivos P2P (Disco P2P del Navegador)

Molecular te permite compartir archivos dentro de tu Espacio Personal (entre tus propios dispositivos) y en Espacios Grupales **directamente entre pares (P2P)**, sin subir tus archivos privados a un servidor en la nube.

## Cómo funciona el Disco P2P del Navegador

A diferencia de Google Drive o Dropbox, **no hay un servidor en la nube guardando tus archivos privados**:

- Cuando agregas un archivo a un Espacio, se guarda localmente en el **Disco P2P del Navegador** privado de tu navegador.
- Solo el pequeño **índice cifrado** (nombre del archivo, carpeta, tamaño y huella de integridad) se sincroniza por el relay para que todos en el Espacio vean qué archivos existen.
- Mientras tu pestaña esté abierta, tu navegador actúa como **semilla (seeder)**, compartiendo el archivo directo con otros miembros autorizados que lo soliciten.
- Cuando otro miembro descarga el archivo, **su navegador también se convierte en semilla**, haciendo que el archivo sea más rápido y resiliente para el resto del grupo.

## Significado de las etiquetas de estado

| Estado | Qué significa |
|---|---|
| **En tu Disco P2P · Compartiendo** | Ya tienes el archivo completo localmente y lo estás compartiendo con los pares conectados en este Espacio. |
| **En línea · N compartiendo** | Uno o más pares que tienen este archivo están conectados ahora mismo. Puedes traerlo de inmediato. |
| **Sin conexión** | Nadie que tenga una copia del archivo está conectado en este momento. En cuanto alguien con el archivo abra el Espacio, volverá a estar disponible. |

> **Consejo:** ¿Quieres compartir archivos 24/7 incluso con el navegador cerrado? Mira el próximo [Nodo Compañero de Sincronización](/es/coming-soon/companion-node).

## Descarga en dos pasos: Traer → Guardar en dispositivo

1. **Traer al Disco P2P:** Haz clic en **Traer** para recibir el archivo por P2P en tu Disco P2P del Navegador. Molecular verifica automáticamente su integridad y comienza a compartirlo con el resto de tu Espacio.
2. **Guardar en dispositivo:** Una vez recibido, haz clic en **Guardar en dispositivo** para exportar una copia normal a la carpeta de Descargas de tu teléfono o computadora (o previsualizar imágenes directo dentro de Documentos).

## Carpetas y gestión del espacio local

- Organiza archivos en carpetas usando el filtro de carpetas y las rutas.
- Revisa el **medidor de uso del Disco P2P del Navegador** en la parte superior del panel.
- Puedes usar **Borrar del Disco P2P** en archivos individuales (o limpiar la caché local) cuando quieras liberar almacenamiento del navegador. Quitar tu copia local deja de compartirla desde tu navegador, sin borrar el registro del archivo para los pares que aún tengan copia.

::: details Bajo el capó (Detalles técnicos)
- **Motor de almacenamiento:** Usa el Origin Private File System del navegador (**OPFS** mediante `OpfsFileStorage`, con respaldo en memoria si OPFS no está disponible).
- **Protocolo de transferencia:** `SpaceFileTransferEngine` (`@molecular/app-files`) anuncia presencia de semillas por `EphemeralChannel`, transmite bloques binarios de 64 KB por WebRTC DataChannels dirigidos entre pares (`WebRtcP2pTransport.sendToPeer`) con ventana deslizante acotada, conmutación automática ante fallos y **verificación SHA-256 completa** antes de marcar un archivo como listo.
- **Sin sobrecarga base64:** Los fragmentos binarios viajan de forma nativa sobre WebRTC DataChannels, sin pasar por el relay de sincronización.
:::
