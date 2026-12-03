# Caso de Uso: Aula y Grupo de Estudio

Ideal para cursos universitarios, talleres, círculos de lectura y cohortes de estudiantes que necesitan un temario compartido, notas colaborativas y distribución de lecturas o archivos grandes sin depender de plataformas cerradas ni límites de nube.

## Configuración recomendada

1. **Crea un Espacio Grupal con la plantilla *Aula Universitaria* ([Guía](/es/guide/groups-and-permissions)):**
   - Molecular crea automáticamente un `README` del curso, carpetas organizadas, etiquetas y vistas `query` funcionales (tablas de entregas y listas de verificación).
2. **Incorpora estudiantes en un solo lote:**
   - Comparte el enlace de invitación el primer día de clases.
   - Abre **Miembros** y haz clic en **Aprobar todos** para admitir a todo el grupo a la vez.
3. **Ajusta permisos seguros para el aula:**
   - Mantén a docentes y ayudantes como **Administradores (Stewards)**.
   - Da acceso de **Solo lectura** al temario base, o activa **Solo documentos propios / Solo archivos propios** para que los estudiantes suban sus entregas y apuntes sin editar ni borrar el trabajo de sus compañeros.
4. **Distribuye diapositivas, lecturas y conjuntos de datos con Archivos P2P ([Guía](/es/guide/p2p-files)):**
   - Agrega los PDFs, presentaciones o datasets del curso a **Archivos P2P**.
   - Conforme los estudiantes descargan los archivos durante la clase o estudio, sus navegadores ayudan automáticamente a compartirlos con el resto del grupo.
5. **Conduce discusiones y apuntes colaborativos:**
   - Usa **Conversación** para preguntas y anuncios de la clase.
   - Usa **Documentos** con `[[WikiLinks]]` para glosarios, resúmenes de lectura y wikis de proyectos.

::: details Bajo el capó (Notas de escalado para aulas)
- **Incorporación en lote:** `Aprobar todos` rota la llave de época del Espacio una sola vez por lote en lugar de una vez por estudiante.
- **Protección del navegador:** Las conexiones WebRTC directas se limitan a 16 pares simultáneos por navegador para que un aula de 40 personas no ralentice los equipos.
- **Control por subruta:** "Solo archivos / solo documentos propios" restringe la escritura a `/by/<memberDid>`, verificado tanto localmente como en el relay.
:::
