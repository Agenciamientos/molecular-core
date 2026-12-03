# Cuenta, Dispositivos y Seguridad

Molecular protege tu espacio usando llaves propias de cada dispositivo en lugar de guardar tu secreto maestro en texto plano. Aquí ves cómo gestionar la recuperación, vincular dispositivos y bloquear tu sesión en el día a día.

## Opciones de recuperación: Correo + PIN vs. Frase de 24 palabras {#recovery-options-email-pin-vs-24-word-phrase}

Al crear una cuenta eliges entre dos modos de recuperación:

- **Bóveda de Recuperación (Correo + PIN):**
  - Ideal para comodidad diaria y para sobrevivir pérdida de teléfono o limpiezas de almacenamiento en Safari.
  - Tu secreto de recuperación se envuelve con tu PIN antes de salir del navegador y se guarda cifrado en el servidor auxiliar.
  - Puedes pasar a **Autocustodia** en cualquier momento en **Ajustes → Seguridad**, guardando tu frase de 24 palabras y revocando la copia del servidor.
- **Autosoberano (Frase de recuperación de 24 palabras):**
  - No se guarda nada en el servidor para recuperación.
  - Anota tus 24 palabras en papel o en un gestor de contraseñas. Quien tenga esas 24 palabras puede recuperar tu identidad, y si las pierdes sin otro dispositivo vinculado, nadie puede restablecerlas por ti.

## Vincular y administrar dispositivos

Cada navegador en el que inicias sesión recibe su propia **Llave de Dispositivo**. Puedes ver y revocar dispositivos en cualquier momento en **Ajustes → Seguridad → Dispositivos activos**.

### Vincular un nuevo dispositivo
1. En un dispositivo ya conectado, abre **Ajustes → Seguridad** e inicia **Vincular dispositivo**.
2. Escanea el código QR o ingresa el PIN corto de vinculación en el nuevo teléfono o computadora.
3. Confirma la solicitud. El nuevo dispositivo recibe su propia llave y sincroniza tus Espacios.

### Revocar un dispositivo perdido o robado
1. Abre **Ajustes → Seguridad → Dispositivos activos** en otro dispositivo.
2. Haz clic en **Revocar** junto al dispositivo perdido.
3. Molecular elimina su autorización y rota las llaves de cifrado del Espacio para que no pueda leer nuevas actualizaciones.

## Bloqueo local de sesión (PIN o Passkey)

Si compartes una computadora o quieres una pantalla de bloqueo adicional en tu teléfono:

1. Ve a **Ajustes → Seguridad → Bloqueo local de sesión**.
2. Elige **PIN local** o **Passkey (biometría / llave física)**.
3. Una vez activado, puedes bloquear tu sesión manualmente en cualquier momento, y al recargar la app te pedirá desbloquear localmente — **100 % sin conexión**, sin contactar a ningún servidor.

## Apps externas conectadas

Molecular puede funcionar como tu bóveda de identidad para apps externas del ecosistema. Cuando una app externa solicita acceso, verás una pantalla de consentimiento con el Espacio y los permisos exactos pedidos. Puedes revisar o revocar cualquier app conectada en **Ajustes → Seguridad → Apps conectadas**.

::: details Bajo el capó (Detalles técnicos)
- **Llaves de dispositivo no extraíbles:** Cada navegador genera una `device_did` Ed25519/WebCrypto y un par de llaves de envoltura local. La frase mnemónica BIP-39 de 24 palabras **no** se guarda en IndexedDB durante el uso diario.
- **Registro de control (`/_meta/control`):** Dispositivos autorizados, miembros y apps externas (`kind: 'app'`) quedan registrados en el Control Log firmado de cada Espacio. La revocación agrega una entrada de revocación y dispara rotación de llave de época (`key.rotate`).
- **`RootManifest` cifrado:** Tu lista de personas y Espacios activos se cifra en el cliente y se sincroniza con instantáneas versionadas optimistas (`GET`/`PUT /api/v1/account/manifest`).
- **Bloqueo local de sesión:** Envuelve la llave de desbloqueo local usando una llave derivada con PBKDF2 (PIN) o la salida PRF de WebAuthn (Passkey).
- **Delegación UCAN acotada:** Las apps externas reciben capacidades UCAN limitadas por ruta (`app:<appId>/read|write|publish`) verificadas tanto en el cliente como en `/ws/sync`.
:::
