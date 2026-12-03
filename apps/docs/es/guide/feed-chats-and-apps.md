# Feed, Chats en Vivo y Apps

Además de tu Página Pública, Documentos y Archivos P2P, Molecular incluye herramientas de comunicación y apps modulares que puedes activar por Espacio.

## Publicaciones, Notas Privadas y Conversación Grupal {#feed-group-discussion}

### Publicaciones Públicas y Formato {#public-posts-formatting}

Abre **Publicaciones y Notas Privadas** (`/feed`) en tu Espacio Personal para publicar novedades, anuncios o artículos en tu página pública y blog `/posts`.

- **Formato Safe Markdown:** Las publicaciones admiten `**negrita**`, `*cursiva*`, encabezados (`#`, `##`), listas con viñetas, citas (`>`) y enlaces `https://`. Usa la barra del editor o cambia a **Vista previa** antes de publicar.
- **Fotos (hasta 4 por publicación):** Las imágenes adjuntas se validan automáticamente, se limpian de metadatos EXIF de cámara/GPS y se recodifican a WebP ligero antes de publicarse. Puedes reordenarlas y agregar pie de foto o texto alternativo.
- **Etiquetas y Colecciones del Menú Superior:** Agrega etiquetas separadas por comas para filtrar, o asigna una publicación a una **Colección del Menú Superior** (configurada en **Página Pública → Menú Superior**) para agrupar artículos en pestañas personalizadas de tu página pública.
- **Respuestas y edición:** Puedes editar publicaciones existentes o añadir respuestas directo desde el hilo.

### Notas Privadas {#private-notes}

Cambia a la pestaña **Notas Privadas** en `/feed` para apuntes personales, listas de preparación o recordatorios:

- **Cifradas de extremo a extremo:** Se guardan cifradas con la llave de tu Espacio (`/apps/feed-private`) y solo tú puedes leerlas en tus dispositivos vinculados.
- **Compatibles con Safe Markdown:** El mismo formato limpio que en las publicaciones públicas.
- **Sin subidas públicas de fotos:** La carga de imágenes públicas está desactivada intencionalmente en Notas Privadas para que nunca se filtren imágenes sin cifrar.

### Conversación Grupal {#group-discussion}

Cada Espacio Grupal incluye un canal de conversación privado y cifrado de extremo a extremo para los miembros autorizados del grupo.

## Chat en Vivo desde tu Página Pública {#storefront-guest-live-chat}

Cuando un visitante envía una consulta o reserva desde tu Página Pública, no necesitas mover la conversación a correo o WhatsApp:

1. Abre **Bandeja** y haz clic en **Iniciar Chat en Vivo** en la solicitud del visitante.
2. Molecular crea un **Espacio de Conversación** cifrado, dedicado y aislado solo para ti y ese visitante.
3. El visitante puede chatear contigo en vivo desde su navegador — **sin necesidad de crear una cuenta**.
4. Si el visitante desea conservar el historial en otros dispositivos, puede convertir su sesión en una identidad Molecular completa en un clic.

Puedes gestionar todas tus conversaciones activas desde la pestaña **Chats** (`/chats`).

## Catálogo Modular de Apps (`/apps`) {#modular-app-catalog-apps}

Abre **Apps** en la barra de navegación para ver las apps integradas y externas disponibles:

### Hábitos y Tareas (Espacio Personal)
Un registro personal privado y cifrado de extremo a extremo con:
- **Registro diario (Check-in)** con campos personales personalizados reutilizables.
- **Tabla de Hábitos Diarios** con rachas y mapa de calor de 14 días.
- **Tablero Kanban de Tareas** con columnas personalizables, columna `Hecho` colapsable y modal de descripción/campos personalizados.
- **Bitácora agrupada por fecha** con check-ins, hábitos completados y cambios de estado de tareas.

### Ajedrez Grupal (Espacios Grupales)
Activa **Ajedrez Grupal** en cualquier Espacio Grupal para jugar partidas en vivo con el grupo, con jugadas instantáneas, ofertas de tablas en dos pasos, notificaciones de fin de partida, controles de **Revisión de partida** y torneos eliminatorios grupales.

### Apps Externas del Ecosistema
Apps de terceros o personalizadas alojadas en sus propios subdominios pueden conectarse a tu identidad Molecular mediante la pantalla de consentimiento `/authorize`. Tú decides qué Espacio y permisos otorgas, y puedes revocar el acceso en cualquier momento en **Ajustes → Seguridad**.

::: details Bajo el capó (Detalles técnicos)
- **Espacios de Conversación aislados:** Cada chat en vivo crea su propio `chat_space_did`. El visitante genera un `guest_did` efímero + `replyToken` en la página pública; al aceptar, tu navegador sella una capacidad acotada de invitado en una invitación HPKE ciega.
- **Salto automático a P2P directo:** Los chats en vivo usan `EphemeralChannel` para indicadores de escritura, presencia y señalización SDP/ICE de WebRTC, conectándose directo por WebRTC DataChannels (puedes desactivarlo en **Ajustes**).
- **Apps modulares con carga diferida:** Apps como Hábitos y Tareas (`/apps/habits/*`) y Ajedrez Grupal (`/apps/chess/*`) se cargan bajo demanda para mantener rápida la carga inicial de la PWA.
:::
