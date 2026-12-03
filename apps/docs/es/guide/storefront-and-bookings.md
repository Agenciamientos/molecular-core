# Página Pública y Reservas

Tu Espacio Personal incluye una página web pública (**Página Pública**) conectada a una **Bandeja de Citas y Contacto** cifrada de extremo a extremo.

## Configurar tu Página Pública {#setting-up-your-public-storefront}

Abre **Página Pública** en la app para editar lo que ven tus visitantes:

- **Perfil y estilo:** Nombre del negocio o personal, biografía, tema visual e idioma (`en` / `es`).
- **Servicios y ofertas:** Agrega elementos con título, descripción, duración y notas de precio.
- **Horarios semanales:** Define tus días y franjas disponibles. Al aprobar una reserva, Molecular actualiza automáticamente tus horarios ocupados públicos para evitar reservas duplicadas.
- **Fotos:** Sube imágenes para tu perfil o servicios. Se convierten automáticamente a WebP y se eliminan los metadatos EXIF de cámara/GPS antes de publicarse.
- **Comparte tu página:** Usa el botón **Compartir** para copiar tu URL pública o mostrar un código QR imprimible.

## Recibir reservas y mensajes cifrados {#receiving-encrypted-bookings-messages}

Cuando un visitante abre tu página pública (incluso dentro del navegador interno de WhatsApp o Instagram):

1. Elige un servicio/horario o completa el formulario de contacto — **sin necesidad de cuenta ni registro**.
2. Su navegador cifra el mensaje directamente para tu Espacio y lo envía.
3. Si activaste las notificaciones en **Ajustes**, recibes una alerta push que respeta tu privacidad (la alerta no contiene texto del mensaje, solo una señal para abrir tu Bandeja).

### Tarjeta de Contacto y Mensajes Directos Cifrados {#contact-card-direct-messages}

Además de las solicitudes desde tu página pública, puedes intercambiar mensajes directos cifrados de extremo a extremo con otros usuarios de Molecular usando tu **Tarjeta de Contacto**:

- **Comparte tu Tarjeta de Contacto:** Cópiala desde **Bandeja → Mensajes → Copiar mi tarjeta** o desde **Página Pública → Compartir → Tarjeta de contacto avanzada**.
- **Envía un mensaje directo:** Pega la Tarjeta de Contacto de otra persona en **Bandeja → Mensajes** para enviarle un mensaje asíncrono cifrado sin que necesite tener una página pública activa.
- **Segura para compartir:** Tu Tarjeta de Contacto solo contiene la dirección pública de cifrado de tu Espacio — nunca tus llaves privadas ni tu frase de recuperación.

## Administrar tu Bandeja de Entrada {#managing-your-inbox}

Abre **Bandeja** para revisar las solicitudes entrantes:

- **Aprobar, Rechazar o Completar** solicitudes de reserva. Las citas aprobadas marcan automáticamente esos horarios como ocupados en tu página pública.
- **Iniciar Chat en Vivo:** Haz clic en **Iniciar Chat en Vivo** en cualquier reserva o consulta para abrir una sala de chat cifrada en tiempo real con ese visitante. Consulta [Feed, Chats en Vivo y Apps](/es/guide/feed-chats-and-apps#storefront-guest-live-chat).

## Exportar y limpiar registros antiguos (Gestión de cuota) {#exporting-clearing-old-records-quota-management}

Para mantener tu espacio ágil y dentro de tu cuota de almacenamiento:

1. Abre **Bandeja** y haz clic en **Exportar y limpiar**.
2. Elige un rango de fechas (por ejemplo, citas completadas o rechazadas con más de 30 días).
3. Descarga un archivo local en **CSV o JSON** para tu respaldo.
4. Confirma la eliminación — Molecular purga esos registros localmente y libera espacio físico en disco en el servidor de sincronización.

::: details Bajo el capó (Detalles técnicos)
- **`site.json` validado por esquema:** Las páginas públicas se renderizan exclusivamente desde un documento `site.json` validado con Zod usando plantillas auditadas en servidor con Schema.org JSON-LD y CSP estricto. No se ejecuta HTML/JS arbitrario de usuario en el plan gratuito.
- **Buzón HPKE ligado al Espacio:** Las solicitudes se cifran en el navegador del visitante con RFC 9180 HPKE hacia un par de llaves derivado del **Espacio** (nunca de tu identidad raíz), protegido con límite de tasa por IP y prueba de trabajo SHA-256 sin estado (`POST /api/dropbox`).
- **Pipeline de imágenes:** Las subidas públicas se validan con `sharp`, se limpian de metadatos EXIF, se recodifican a WebP y se contabilizan atómicamente contra tu cuota de almacenamiento de objetos.
- **Reclamación física de espacio:** Exportar y limpiar ejecuta poda de prefijos en Willow + compactación en servidor para que los registros eliminados reduzcan realmente tu uso medido en NVMe.
:::
