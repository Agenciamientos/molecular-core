# Documentos y Wiki Colaborativa

Tanto tu Espacio Personal (`/docs`) como los Espacios Grupales (pestaña **Documentos**) incluyen una wiki y cuaderno colaborativo local-first. Varias personas pueden editar la misma página a la vez, o editar sin conexión y fusionar los cambios sin perder nada al reconectarse.

## Organizar páginas y carpetas

- **Rutas de carpetas:** Organiza páginas en carpetas como `guias/inicio` o `semana-01/notas`.
- **Vista automática de `README`:** Cualquier carpeta que contenga una página `README` la muestra automáticamente como portada de la carpeta, igual que en un repositorio de código.
- **Imágenes P2P integradas:** Puedes insertar imágenes guardadas en [Archivos P2P](/es/guide/p2p-files) del Espacio directamente dentro de tus documentos.

## Enlaces y metadatos

- **WikiLinks:** Escribe `[[Nombre de Página]]` en cualquier documento para enlazar a otra página del mismo Espacio.
- **Enlaces inversos automáticos (Backlinks):** Cada página muestra automáticamente todas las demás páginas que la enlazan, facilitando bases de conocimiento conectadas.
- **Etiquetas y campos personalizados:** Agrega etiquetas (p. ej., `temario`, `borrador`) y campos clave/valor estructurados (p. ej., `estado: abierto`, `entrega: 2026-12-10`, `done: false`) a cualquier página.

## Bloques `query` en vivo

Puedes incrustar vistas dinámicas que se actualizan solas dentro de cualquier documento Markdown usando un bloque ```` ```query ````. Se admiten tres formatos:

- **`list`** — lista compacta con viñetas de las páginas que coinciden.
- **`table`** — tabla estructurada mostrando los campos personalizados elegidos como columnas.
- **`checklist`** — casillas interactivas enlazadas directo a un campo booleano de cada página (al marcar una casilla se actualiza la página automáticamente).

**Ejemplo:**

````markdown
```query
view: checklist
folder: tareas
tag: sprint
field: done
```
````

> **Consejo:** Al crear un Espacio Grupal con una **Plantilla de inicio** (*Aula Universitaria*, *Hogar Familiar* o *Equipo / Grupo de Estudio*) se crean páginas `README` y bloques `query` funcionales que puedes copiar y adaptar.

::: details Bajo el capó (Detalles técnicos)
- **Colaboración CRDT:** `@molecular/app-docs` (`DocsApp` + `DocCrdtSession`) usa CRDTs de **Yjs**. Las pulsaciones en tiempo real y la presencia de editores activos se sincronizan por `EphemeralChannel`, mientras que las instantáneas cifradas compactadas se guardan en Willow para fusión sin pérdidas fuera de línea.
- **Bloques `query` seguros:** El analizador ```` ```query ```` es estrictamente declarativo (no ejecuta JavaScript arbitrario) y filtra el índice local de metadatos del Espacio para vistas `list`, `table` y `checklist`.
- **Permisos por subruta:** En Espacios Grupales con "solo documentos propios" activado para un miembro, las páginas se acotan bajo `/by/<memberDid>` para que ningún miembro sobrescriba páginas ajenas.
:::
