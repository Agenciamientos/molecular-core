# Próximamente: Directorios, RSS y Sindicación al Fediverso

> **Estado:** Planificado (Etapa 13) — aún no publicado.

Las páginas públicas no deberían depender de algoritmos cerrados de redes sociales para ser descubiertas. Molecular planea herramientas abiertas de descubrimiento y sindicación gestionadas por comunidades.

## Qué permitirá

- **Feeds RSS y JSON integrados:** Toda página pública con publicaciones en el Feed expondrá automáticamente `/feed.xml` (RSS/Atom) y `/feed.json` para que cualquiera pueda seguir tus novedades en cualquier lector estándar.
- **Seguible desde el Fediverso (Mastodon y ActivityPub):** Difusión opcional vía ActivityPub para que seguidores en Mastodon y otras plataformas del Fediverso reciban tus actualizaciones directamente.
- **Directorios locales gestionados por curadores:** Organizadores comunitarios, gremios o redes locales podrán gestionar su propio **Espacio de Directorio Curado** — aprobando páginas miembro, organizándolas por categoría/región y publicando un directorio web con búsqueda.
- **Lector de Suscripciones integrado:** Una pestaña limpia de **Suscripciones** dentro de Molecular para seguir feeds RSS/Atom, JSON Feeds y cuentas del Fediverso, con exportación portable en OPML.

::: details Bajo el capó (Arquitectura planificada)
- Metadatos opcionales de directorio (`categories`, `region`, `tags`, `directoryOptIn`) en `site.json`.
- Espacios de Directorio Curado respaldados por un índice derivado SQLite FTS5 para búsqueda rápida por categoría/región y feeds agregados.
- Shim opcional de difusión ActivityPub (WebFinger + `Create`/`Update`/`Delete` firmados con HTTP-Signature y `Announce` de directorios).
- Lista de suscripciones + exportación OPML guardadas en tu Espacio sincronizado; elementos descargados en caché local efímera mediante un Feed Fetcher Shim removible y endurecido contra SSRF (evitable al usar el Nodo Compañero).
:::
