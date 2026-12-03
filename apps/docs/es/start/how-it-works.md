# Cómo funciona

No necesitas saber nada de criptografía ni redes P2P para usar Molecular a diario. Esta página ofrece un mapa sencillo de dónde viven tus datos y cómo viajan entre dispositivos.

## Datos públicos vs. privados

Cada app dentro de un Espacio usa uno de tres niveles de visibilidad:

1. **Lectura Pública** — Lo que eliges publicar explícitamente (perfil de tu Página Pública, lista de servicios, horarios, fotos públicas y publicaciones del Feed público). Cualquiera con tu enlace puede verlo en un navegador normal.
2. **Buzón Público (Cifrado de solo escritura)** — El formulario de reservas o contacto en tu página pública. Los visitantes pueden enviarte una solicitud sin iniciar sesión, y el mensaje se cifra en su navegador para que **solo tu Espacio pueda leerlo**.
3. **Privado (Cifrado de extremo a extremo)** — Tu Bandeja de Entrada, Chats en Vivo, Conversaciones Grupales, Documentos Colaborativos, Archivos P2P y Hábitos y Tareas. Solo los miembros autorizados de ese Espacio pueden descifrarlos.

## Cómo se sincronizan tus dispositivos

- Cuando editas un documento, apruebas una cita o envías un mensaje, se guarda **de inmediato en tu dispositivo**.
- Luego tu navegador sincroniza el cambio cifrado hacia tus otros dispositivos y hacia el relay de respaldo ciego (*blind-seeding*) para que tus datos estén listos cuando tu teléfono despierte.
- Cuando dos dispositivos o miembros de un grupo están en línea al mismo tiempo (por ejemplo, en un chat en vivo o al transferir archivos P2P), Molecular puede conectar ambos navegadores directamente entre pares.

## En qué se diferencian los archivos del texto

- **Datos estructurados ligeros** (configuración de página, citas, chats, documentos, tareas) se sincronizan automáticamente a través del relay cifrado para estar disponibles incluso cuando tus otros dispositivos están desconectados.
- **Imágenes públicas de tu página** se optimizan (se convierten a WebP eliminando metadatos EXIF de ubicación/cámara) y se guardan en almacenamiento de objetos para que tu página cargue rápido.
- **Archivos P2P privados** viven en tu **Disco P2P del Navegador** y se transfieren directo entre pares conectados en tu Espacio — nunca se suben a un servidor central en la nube. Consulta [Archivos P2P](/es/guide/p2p-files).

## Cuotas de almacenamiento y cómo mantenerte ligero

Como el relay almacena copias cifradas de sincronización para tus espacios, las cuentas gratuitas tienen una cuota ligera de sincronización (2 MB para registros sincronizados + 10 MB para imágenes públicas). Puedes exportar y limpiar citas antiguas en un clic cuando quieras para liberar espacio al instante.

::: details Bajo el capó (Detalles técnicos)
- **Almacenamiento y sincronización local-first:** Impulsado por `@molecular/core` sobre el protocolo Willow (`@earthstar/willow`) respaldado por IndexedDB en el navegador.
- **Identidad y llaves de dispositivo:** Cada navegador genera una `device_did` no extraíble en WebCrypto. Tus personas y Espacios activos se sincronizan en un `RootManifest` cifrado.
- **Criptografía del Buzón (Drop-Box):** Las solicitudes públicas se sellan en el navegador del visitante usando RFC 9180 HPKE hacia un par de llaves **ligado al Espacio** (desacoplado de tu identidad raíz), protegido con prueba de trabajo SHA-256 sin estado y notificaciones Web Push VAPID sin contenido.
- **Transporte P2P directo:** Los chats en vivo, documentos colaborativos y transferencias de archivos P2P usan WebRTC DataChannels (`WebRtcP2pTransport`) sobre señalización `EphemeralChannel`, con un límite de 16 pares simultáneos por navegador para proteger CPU y RAM.
- **Capacidades acotadas:** Los permisos grupales y apps externas usan tokens UCAN verificados tanto localmente como en el borde de rutas de `/ws/sync`.
:::
