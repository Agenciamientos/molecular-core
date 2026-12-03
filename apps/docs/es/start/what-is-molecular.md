# ¿Qué es Molecular?

Molecular es una **plataforma local-first de trabajo y publicación**. Reúne tres herramientas que normalmente requieren servicios separados:

1. **Una página pública** — un sitio rápido y limpio para mostrar tus servicios, horarios, fotos y anuncios públicos.
2. **Un espacio personal privado** — tu bandeja de entrada cifrada para reservas y mensajes de clientes, además de documentos personales, archivos y seguimiento de hábitos y tareas.
3. **Espacios grupales privados** — salas compartidas para un equipo, aula, grupo de estudio o familia con conversación, documentos colaborativos, archivos P2P y apps modulares.

## En qué se diferencia de las apps web tradicionales

En la mayoría de las plataformas web, tu cuenta, tus mensajes y tus archivos viven dentro de la base de datos de una empresa. Si te vas o pierdes el acceso, pierdes tu espacio.

En Molecular:

- **Tu dispositivo guarda tu espacio primero.** Las páginas cargan rápido y siguen funcionando incluso con conexiones móviles inestables.
- **Los datos privados están cifrados de extremo a extremo.** Reservas, chats privados, conversaciones grupales, documentos y notas personales se cifran antes de salir de tu dispositivo.
- **El servidor es un ayudante, no el dueño.** Reenvía actualizaciones cifradas mientras tu teléfono duerme, sirve tu página pública a visitantes web y recibe solicitudes de reserva cifradas.
- **Sin rastreadores ni scripts de anuncios.** Las páginas públicas son ligeras y funcionan sin problemas dentro de navegadores restringidos (como los navegadores internos de WhatsApp o Instagram).

## Tres conceptos básicos

| Concepto | Qué significa en el día a día |
|---|---|
| **Tu Identidad** | Quién eres en todos tus dispositivos. Puedes entrar fácilmente con recuperación por correo + PIN, o gestionar directamente tu frase de recuperación de 24 palabras. |
| **Tu Espacio Personal** | Tu espacio individual (de 1 persona). Contiene tu Página Pública, tu Bandeja de Citas y Mensajes, tus Documentos, Archivos, Feed y Hábitos y Tareas. |
| **Espacios Grupales** | Salas compartidas que creas o a las que te unes (por ejemplo, un aula, equipo o grupo familiar). Cada Espacio tiene sus propios miembros, permisos y apps activas. |

::: details Bajo el capó (Detalles técnicos)
Molecular está construido sobre una jerarquía de 4 capas:

```text
Semilla Raíz / Identidad Soberana
 └── Persona (identidad derivada no vinculable)
      └── Espacio (espacio personal de 1 persona, sala de chat o grupo multi-miembro)
           ├── Roles y Capacidades (Administrador / Miembro / Invitado + alcances por app)
           └── Apps Instaladas (Lectura Pública, Buzón Cifrado o Privado E2EE)
```

- **Cero lógica de negocio en el servidor:** No hay tablas SQL en el servidor para citas, chats, documentos ni permisos grupales. El estado vive en almacenes local-first portables y verificables criptográficamente (`@earthstar/willow`).
- **Shims removibles:** El VPS solo provee transporte/blind-seeding (`wss://`), custodia opcional cifrada de recuperación, renderizado HTML de páginas públicas desde `site.json` y un buzón cifrado (Drop-Box).
- **Aislamiento estricto de orígenes:** La app del propietario (`app.molpub.online`) está separada de las páginas públicas (`sites.molpub.online` / `*.sites.molpub.online` / dominios propios).
:::

## Siguientes pasos

- Aprende [Cómo funciona](/es/start/how-it-works) en términos sencillos.
- Sigue el [Inicio rápido](/es/start/quick-start) para configurar tu espacio en pocos minutos.
- Explora los [Casos de uso](/es/use-cases/service-business) para ver cómo organizar tus espacios.
