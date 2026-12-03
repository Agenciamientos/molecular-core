# Solución de problemas y Preguntas frecuentes

## Archivos P2P

### ¿Por qué un archivo aparece *Sin conexión*?
Los Archivos P2P privados se guardan en los **Discos P2P del Navegador** de cada miembro, no en un servidor en la nube. Un archivo aparece *Sin conexión* cuando ninguno de los pares que tienen copia mantiene el Espacio abierto en su navegador. En cuanto alguien con el archivo abra el Espacio, el estado pasa a **En línea** y podrás traerlo.

### ¿Por qué hay dos pasos: *Traer* y *Guardar en dispositivo*?
- **Traer** transfiere el archivo cifrado por P2P a tu Disco P2P del Navegador, verifica su integridad y permite que tu navegador ayude a compartirlo con el resto del grupo.
- **Guardar en dispositivo** exporta una copia normal a la carpeta de Descargas de tu teléfono o computadora.

### ¿Cómo libero almacenamiento del navegador usado por Archivos P2P?
Abre el panel de **Archivos P2P** y haz clic en **Borrar del Disco P2P** en archivos grandes que ya no necesites compartir. Esto libera espacio local sin borrar el archivo para otros pares que todavía tengan copia.

---

## Cuenta, Dispositivos y Recuperación

### ¿Qué pasa si borro los datos del navegador o pierdo mi teléfono?
- **Si tienes otro dispositivo vinculado:** Abre Molecular en tu teléfono/navegador nuevo y vincúlalo desde **Ajustes → Seguridad → Vincular dispositivo** en tu dispositivo existente. Ahí mismo puedes revocar el teléfono perdido.
- **Si activaste Recuperación por Correo + PIN:** Inicia sesión en un navegador nuevo con tu correo y tu PIN de recuperación para restaurar tu espacio.
- **Si elegiste autocustodia de 24 palabras:** Ingresa tu frase de recuperación de 24 palabras en la pantalla de recuperación inicial.

### ¿Por qué Molecular pide mi PIN o Passkey al recargar?
Activaste el **Bloqueo local de sesión** en **Ajustes → Seguridad**. Esto protege tu espacio en dispositivos compartidos y funciona 100 % sin conexión. Puedes cambiarlo o desactivarlo en cualquier momento en **Ajustes → Seguridad**.

---

## Página Pública, Reservas y Cuotas

### ¿Mis clientes necesitan una cuenta de Molecular para reservar o chatear conmigo?
No. Los visitantes pueden ver tu página pública, enviar una solicitud cifrada de reserva o contacto e incluso unirse a un **Chat en Vivo** directo desde su navegador (incluyendo los navegadores internos de WhatsApp e Instagram) sin registrarse.

### Me estoy acercando a mi cuota de almacenamiento — ¿cómo libero espacio?
1. Para registros sincronizados (citas/mensajes): abre **Bandeja → Exportar y limpiar**, descarga un respaldo CSV/JSON de registros antiguos completados o rechazados y confirma la eliminación. Esto libera espacio físico en el servidor de sincronización.
2. Para imágenes públicas: elimina fotos que ya no uses desde **Página Pública**.

### No recibo notificaciones de nuevas reservas {#i-m-not-receiving-booking-notifications}
Revisa **Ajustes** para confirmar que las **Notificaciones Web Push** estén activadas y permitidas por tu navegador/sistema. En iOS, primero debes agregar `app.molpub.online` a tu **Pantalla de inicio** (*Compartir → Agregar a inicio*) para que Safari habilite notificaciones Web Push.

---

## Chat en Vivo y Conectividad

### ¿Puedo desactivar las conexiones directas entre pares (WebRTC)? {#can-i-disable-direct-peer-to-peer-webrtc-connections}
Sí. En **Ajustes** puedes desactivar el transporte P2P directo por WebRTC si prefieres no abrir conexiones directas en una red restringida. La sincronización y el chat de texto seguirán funcionando mediante el relay cifrado (nota: la transferencia de Archivos P2P requiere WebRTC).
