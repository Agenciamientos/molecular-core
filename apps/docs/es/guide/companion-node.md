# Nodo Compañero de Sincronización (`molecular-node`)

El **Nodo Compañero de Sincronización** (`@molecular/node` / `molecular-node`) es un demonio opcional para Linux (CLI y `systemd`) que puedes ejecutar en tu computadora, servidor casero o Raspberry Pi para darle a tu Hábitat y Espacios Grupales **compartición P2P 24/7**, **sincronización de carpetas locales grandes (100 GB+)**, **instantáneas locales automáticas** y **sincronización de Documentos Markdown**.

::: tip Navegador vs. Nodo Compañero
- El **Disco P2P del Navegador** funciona sin instalar nada, pero solo comparte archivos mientras la pestaña está abierta y dentro de los límites de almacenamiento del navegador.
- El **Nodo Compañero** corre en segundo plano como un par autorizado (`device_did`) de tus Espacios, manteniendo tus archivos disponibles incluso con el navegador cerrado.
- **Límite de medios públicos:** Las imágenes de tu Página Pública permanecen en S3/R2 para que visitantes y WebViews móviles siempre puedan cargarlas por HTTPS aunque tu nodo esté apagado.
:::

---

## 1. Requisitos y Vinculación

- **Sistema:** Linux (escritorio, laptop, servidor casero o Raspberry Pi)
- **Entorno:** Node.js **22+ LTS**
- **Usuario:** Ejecútalo como un usuario regular sin privilegios (`molecular-node` rechaza ejecutarse como `root` salvo que se indique explícitamente).

### Vincular tu nodo

```bash
# Vinculación interactiva (muestra código QR, enlace y PIN de 6 dígitos)
molecular-node pair --url https://app.molpub.online

# Recomendado en laptops o equipos compartidos: cifrar keystore.json en reposo
molecular-node pair --url https://app.molpub.online \
  --passphrase-file ~/.config/molecular-node/passphrase.txt \
  --encrypt-keystore
```

Abre el enlace impreso (o ve a **Ajustes → Seguridad → Vincular Nuevo Dispositivo** en la app web) e introduce el PIN de 6 dígitos.

### Administrar e Iniciar

```bash
# Interfaz interactiva en terminal (cuotas, modos de carpeta, instantáneas, Grupos)
molecular-node ui

# Iniciar el demonio P2P de sincronización y compartición
molecular-node start
```

También puedes ver el estado en vivo de tu Nodo Compañero, alertas de salud y uso de almacenamiento en la app web dentro de **Ajustes**.

---

## 2. Modos de Sincronización y Uso Seguro

Por defecto, las carpetas sincronizadas viven en `~/Molecular/` (configurable con `MOLECULAR_NODE_SYNC_DIR`) y los datos internos del nodo en `~/.local/share/molecular-node/` (configurable con `MOLECULAR_NODE_DATA_DIR`).

| Modo | Comportamiento | Cuándo usarlo |
|---|---|---|
| **`protected`** *(Por defecto)* | Los archivos se materializan en solo lectura (`0444`) mediante reflinks CoW o enlaces duros. Borrar un archivo localmente detiene su compartición local **sin** borrarlo del Espacio. Usa `unlock` / `lock` para editar. | Uso general y Espacios Grupales compartidos |
| **`receive-only`** | Copia en local los archivos remotos del Espacio; ignora adiciones y borrados locales. Se aplica automáticamente en Grupos de solo lectura. | Respaldos y espejos de solo lectura |
| **`two-way`** | Sincronización bidireccional completa. **Borrar un archivo localmente lo borra inmediatamente del Espacio (y para todo el Grupo)** y desactiva la protección `0444`. | Carpetas personales donde realmente deseas propagar borrados locales |

### Editar archivos protegidos (`unlock` / `lock`)

Nunca ejecutes `chmod +w` manualmente sobre un archivo `0444` en una carpeta `protected`—en sistemas de archivos sin reflinks CoW, editar un enlace duro en el sitio puede corromper el bloque compartido. Usa siempre el flujo de bloqueo:

```bash
# 1. Toma un bloqueo de asesoría y haz el archivo escribible (0644)
molecular-node unlock reportes/presupuesto.xlsx

# 2. Edita y guarda en tu aplicación (el demonio confirma automáticamente, o ejecuta lock)
molecular-node lock reportes/presupuesto.xlsx
```

### Reglas de uso seguro

- **Nunca apuntes `molecular-node` a una carpeta ya gestionada por Dropbox, Syncthing, Nextcloud o MEGA.** Ejecutar dos motores de sincronización sobre la misma carpeta provoca conflictos y borrados en bucle.
- **Nunca lo ejecutes como `root`.** Los permisos `0444`/`0600` y la propiedad de archivos pueden romperse o exponer claves.
- **Confirma `two-way` conscientemente.** Cambiar una carpeta a `two-way` exige `--yes` en la CLI (o confirmación `[y/N]` en `molecular-node ui`).

---

## 3. Riesgos de Pérdida de Datos y Recuperación

1. **Propagación de borrados en `two-way`:** Borrar un archivo localmente en modo `two-way` lo elimina del Espacio para todos los miembros. Usa `protected` o `receive-only` salvo que necesites propagar borrados.
2. **Sincronización de Documentos (`DocsSyncEngine`) es *Last-Write-Wins* (LWW):**
   - Solo sincroniza archivos `.md`, `.markdown` y `.txt`.
   - **No edites el mismo documento simultáneamente** en un editor local (Obsidian, VS Code) y en el navegador; prevalecerá el último guardado.
   - Como red de seguridad, antes de sobrescribir un `.md` local modificado con una actualización remota, `molecular-node` guarda hasta 5 copias rotativas en `.molecular-doc-backups/`.
3. **Poda de instantáneas por cuota:**
   - Las instantáneas automáticas deduplicadas (`1h` / `1d` / `1w`) protegen frente a cambios o borrados accidentales, y **ningún par remoto puede borrar tus instantáneas locales**.
   - Sin embargo, si el uso de bloques supera la cuota configurada (`config set-quota`), el demonio eliminará primero las **instantáneas más antiguas** para respetar la cuota. Revisa las alertas de cuota y espacio en disco en los registros y en **Ajustes**.
4. **Riesgo de nodo único:** Si un archivo existía únicamente en un nodo sin conexión y borras (`rm -rf`) tanto tu carpeta de trabajo como `~/.local/share/molecular-node`, no podrá recuperarse.

### Restaurar y Verificar Datos

```bash
# Listar instantáneas locales retenidas
molecular-node snapshots list

# Restaurar archivos faltantes desde una instantánea (usa --overwrite para reemplazar modificados)
molecular-node snapshots restore <snapshotId>

# Verificar integridad SHA-256 de todos los bloques locales y aislar archivos corruptos
molecular-node verify
```

---

## 4. Espacios Grupales

```bash
# Mostrar tu Tarjeta de Miembro para compartirla con un Steward del Grupo
molecular-node groups card

# Unirse a un Espacio Grupal mediante enlace o código de invitación
molecular-node groups join "<inviteUrlOrCode>" --note "Nodo siempre encendido"

# Listar Grupos unidos o dejar de sincronizar un Grupo (conserva los archivos locales)
molecular-node groups list
molecular-node groups remove <spaceDid>
```

---

## 5. Seguridad, Privacidad y Mitigación de Zero-Days

### Cifrado del `keystore.json` en reposo

Por defecto, `keystore.json` se guarda con permisos `0600` (legible solo por tu usuario Linux). En laptops o servidores compartidos, cífralo en reposo con `scrypt` + `AES-256-GCM`:

```bash
# Cifrar un keystore.json existente
molecular-node keystore encrypt --passphrase-file ~/.config/molecular-node/passphrase.txt

# Ejecutar comandos con keystore cifrado (o definir MOLECULAR_NODE_PASSPHRASE)
molecular-node --passphrase-file ~/.config/molecular-node/passphrase.txt start
```

### Visibilidad de IP en WebRTC y `--no-webrtc`

- Con WebRTC activado (por defecto), las transferencias P2P directas intercambian candidatos ICE, lo que significa que **los miembros del Grupo con los que conectes pueden ver la IP pública/local de tu nodo**.
- Si solo necesitas sincronización de metadatos y registros por WebSocket TLS hacia tu servidor auxiliar (o deseas eliminar la superficie de análisis UDP/DTLS/SCTP de WebRTC), inicia el demonio con:

```bash
molecular-node start --no-webrtc
```

### Aislamiento (`systemd` y Node `--permission`)

Dado que `molecular-node` procesa datos de pares remotos y mantiene claves en memoria mientras corre, aplica el principio de mínimo privilegio:

1. **Usuario sin privilegios + `systemd` endurecido:** Usa la plantilla `src/apps/node/deploy/molecular-node.service.example`, que aplica:
   - `ProtectSystem=strict`, `ProtectHome=tmpfs` y `ReadWritePaths=` limitado **únicamente** a `dataDir` y `syncRootDir`
   - `CapabilityBoundingSet=`, `NoNewPrivileges=true`, `RestrictNamespaces=true`, `SystemCallFilter=@system-service`
   - `MemoryMax=512M` para acotar el impacto de ataques DoS/OOM
   - `LoadCredential=molecular-passphrase:...` para desbloquear `keystore.json` cifrado en servidores desatendidos
2. **Sandbox `--permission` de Node 22+:** Añade una segunda barrera a nivel de V8:
   ```bash
   node --permission \
     --allow-fs-read="$HOME/.local/share/molecular-node" \
     --allow-fs-write="$HOME/.local/share/molecular-node" \
     --allow-fs-read="$HOME/Molecular" \
     --allow-fs-write="$HOME/Molecular" \
     $(which molecular-node) start
   ```
3. **Compartimentar Grupos no confiables:** Usa `--data-dir` para ejecutar instancias separadas entre Grupos públicos/externos y tu Hábitat privado.
4. **Respuesta ante incidentes:** Si un equipo se pierde o resulta comprometido, **revoca su `device_did`** de inmediato en la app web (**Ajustes → Seguridad**), lo cual también rota la clave de época del Espacio.
