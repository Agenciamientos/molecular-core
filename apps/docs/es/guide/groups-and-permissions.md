# Espacios Grupales y Permisos

Los Espacios Grupales te permiten colaborar en privado con un aula, equipo, grupo de estudio o familia. Cada Espacio está aislado con sus propios miembros, apps activas y llaves de cifrado.

## Crear un Espacio Grupal

1. Abre **Grupos** (o usa el **Selector de Espacios** en el encabezado) y haz clic en **Nuevo Espacio Grupal**.
2. Ponle un nombre a tu Espacio.
3. Opcionalmente elige una **Plantilla de inicio**:
   - **Grupo en blanco** — espacio limpio.
   - **Aula Universitaria** — incluye `README`, carpetas de temario/tareas y vistas `query` listas para usar.
   - **Hogar Familiar** — notas compartidas del hogar, listas de verificación y carpetas.
   - **Equipo / Grupo de Estudio** — centro de proyecto, notas de reuniones y consultas de tareas.

Puedes activar o desactivar apps individuales (*Conversación*, *Archivos P2P*, *Documentos*, *Ajedrez Grupal*) por Espacio en cualquier momento desde la configuración del Espacio.

## Invitar y aprobar miembros

1. Como **Administrador (Steward)**, genera un enlace o código de invitación en el panel de **Miembros** y compártelo con tu grupo.
2. Cuando las personas abren el enlace, envían una solicitud de ingreso.
3. Aprueba miembros uno por uno — o haz clic en **Aprobar todos** para incorporar a toda una clase o equipo en un solo lote.

## Roles y permisos granulares

Molecular ofrece a los Administradores control detallado sobre lo que cada miembro puede hacer:

- **Administrador (Steward):** Control completo del Espacio (gestionar miembros, rotar llaves, ajustar permisos, activar/desactivar apps).
- **Miembro (Personalizable):**
  - Empieza con acceso de **Solo lectura** en las apps activas, o puedes habilitar escritura por app:
    - **Conversación** (publicar mensajes)
    - **Archivos P2P** (compartir/indexar archivos)
    - **Documentos** (crear/editar páginas wiki)
    - **Ajedrez** (crear/jugar partidas)
  - **Solo archivos propios / Solo documentos propios:** Limita a un miembro para que pueda subir sus propios archivos o editar sus propias páginas sin modificar ni borrar el trabajo de otros miembros (ideal para aulas y entregas de estudiantes).
- **Actualizar acceso:** Usa el diálogo **Permisos → Actualizar y refrescar acceso** en cualquier miembro. Su cliente actualiza sus permisos automáticamente en la siguiente sincronización.
- **Revocar a un miembro:** Quitar a un miembro revoca su acceso de inmediato y rota la llave de cifrado del Espacio para futuras actualizaciones.

::: details Bajo el capó (Detalles técnicos)
- **Rotación de llave en lote:** `SpaceClient.addMembersBatch` rota la llave de época una sola vez por lote en lugar de una vez por miembro, agilizando incorporaciones grandes.
- **Capacidades UCAN por ruta:** `buildGroupMemberCapabilities` emite alcances UCAN como `app:docs/read`, `app:docs/write`, o alcances por subruta `app:files/write:/by/<memberDid>` para "solo archivos/documentos propios".
- **Límite de escalado WebRTC:** Los Espacios Grupales limitan las conexiones WebRTC directas a **16 pares simultáneos** (`DEFAULT_MAX_WEBRTC_PEERS = 16`) para que grupos grandes nunca saturen la CPU o memoria del navegador.
:::
