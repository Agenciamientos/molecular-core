# Próximamente: Llamadas de Audio P2P y Pantalla Compartida

> **Estado:** Planificado (Etapa 14) — aún no publicado.

Reuniones rápidas de voz, horas de consulta en grupos de estudio y recorridos compartiendo pantalla directamente dentro de tus Espacios Grupales — sin salir a un enlace externo de videollamada.

## Qué permitirá

- **Llamadas grupales de audio en un clic:** Únete a una sala de voz en vivo desde cualquier Espacio Grupal con silencio/activar micrófono, selector de dispositivo de audio e indicador de quién habla.
- **Pantalla compartida en vivo:** Comparte tu pantalla (un presentador activo a la vez) para revisiones, demostraciones o clases (solo lectura en Safari móvil).
- **Privacidad directa entre pares:** El audio y la pantalla se conectan directamente entre los navegadores de los participantes para grupos pequeños (hasta **10 participantes**), sin servidor central de medios.

::: details Bajo el capó (Arquitectura planificada)
- Controlador `@molecular/app-call` usando malla WebRTC P2P pura sobre la señalización existente de `EphemeralChannel` (`call.join`, `call.leave`, `call.mute`, `call.screen`, SDP/ICE), con un máximo de 10 participantes.
- Usa transceptores de video preasignados para renegociación limpia al compartir pantalla.
- Incluye STUN por defecto (con aviso claro de NAT/firewall si falla la conexión P2P directa) manteniendo `VITE_MOLECULAR_ICE_SERVERS` configurable; un puente TURN + SFU E2EE (p. ej., LiveKit/Jitsi) queda reservado como mejora futura para salas de más de 10 personas y firewalls corporativos estrictos.
:::
