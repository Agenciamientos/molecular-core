import { defineConfig } from 'vitepress';

const FOOTER_COPYRIGHT =
  'Molecular · <a href="https://agenciamientos.org" target="_blank" rel="noopener noreferrer">Agenciamientos SA</a>';

export default defineConfig({
  title: 'Molecular Docs',
  description:
    'User guide, use cases, and technical details for Molecular — local-first digital homesteads and private group spaces.',
  cleanUrls: true,
  outDir: './dist',
  lastUpdated: true,

  head: [['meta', { name: 'theme-color', content: '#4a6b52' }]],

  themeConfig: {
    search: {
      provider: 'local',
      options: {
        locales: {
          es: {
            translations: {
              button: {
                buttonText: 'Buscar',
                buttonAriaLabel: 'Buscar en la documentación',
              },
              modal: {
                noResultsText: 'Sin resultados para',
                resetButtonTitle: 'Limpiar búsqueda',
                footer: {
                  selectText: 'para seleccionar',
                  navigateText: 'para navegar',
                  closeText: 'para cerrar',
                },
              },
            },
          },
        },
      },
    },
    outline: {
      level: [2, 3],
    },
  },

  locales: {
    root: {
      label: 'English',
      lang: 'en-US',
      themeConfig: {
        siteTitle: 'Molecular Docs',
        nav: [
          { text: 'Start Here', link: '/start/what-is-molecular' },
          { text: 'Guides', link: '/guide/account-and-security' },
          { text: 'Use Cases', link: '/use-cases/service-business' },
          { text: 'Coming Soon', link: '/coming-soon/companion-node' },
          { text: 'FAQ', link: '/faq' },
          { text: 'Open App', link: 'https://app.molpub.online' },
        ],
        sidebar: [
          {
            text: 'Start Here',
            items: [
              { text: 'What is Molecular?', link: '/start/what-is-molecular' },
              { text: 'How It Works', link: '/start/how-it-works' },
              { text: 'Quick Start', link: '/start/quick-start' },
            ],
          },
          {
            text: 'Day-to-Day Guides',
            items: [
              { text: 'Account, Devices & Security', link: '/guide/account-and-security' },
              { text: 'Storefront & Bookings', link: '/guide/storefront-and-bookings' },
              { text: 'Group Spaces & Permissions', link: '/guide/groups-and-permissions' },
              { text: 'P2P Files (Browser P2P Disk)', link: '/guide/p2p-files' },
              { text: 'Collaborative Docs & Wiki', link: '/guide/docs-and-wiki' },
              { text: 'Feed, Live Chats & Apps', link: '/guide/feed-chats-and-apps' },
            ],
          },
          {
            text: 'Use Cases',
            items: [
              { text: 'Solo Service Business', link: '/use-cases/service-business' },
              { text: 'Classroom & Study Group', link: '/use-cases/classroom-and-study-group' },
              { text: 'Family Homestead & Small Team', link: '/use-cases/family-and-team' },
            ],
          },
          {
            text: 'Coming Soon',
            items: [
              { text: 'Companion Sync Node', link: '/coming-soon/companion-node' },
              { text: 'P2P Group Audio & Screen Share', link: '/coming-soon/audio-calls' },
              { text: 'Directories, RSS & Fediverse', link: '/coming-soon/directories-and-syndication' },
            ],
          },
          {
            text: 'Help',
            items: [{ text: 'Troubleshooting & FAQ', link: '/faq' }],
          },
        ],
        footer: {
          message: 'Local-first digital homesteads & private group spaces.',
          copyright: FOOTER_COPYRIGHT,
        },
      },
    },
    es: {
      label: 'Español',
      lang: 'es-ES',
      title: 'Documentación de Molecular',
      description:
        'Guía de uso, casos prácticos y detalles técnicos de Molecular — espacios digitales local-first y salas grupales privadas.',
      themeConfig: {
        siteTitle: 'Molecular Docs',
        outlineTitle: 'En esta página',
        docFooter: {
          prev: 'Anterior',
          next: 'Siguiente',
        },
        lastUpdated: {
          text: 'Actualizado',
        },
        darkModeSwitchLabel: 'Apariencia',
        sidebarMenuLabel: 'Menú',
        returnToTopLabel: 'Volver arriba',
        langMenuLabel: 'Cambiar idioma',
        nav: [
          { text: 'Comenzar', link: '/es/start/what-is-molecular' },
          { text: 'Guías', link: '/es/guide/account-and-security' },
          { text: 'Casos de Uso', link: '/es/use-cases/service-business' },
          { text: 'Próximamente', link: '/es/coming-soon/companion-node' },
          { text: 'Preguntas', link: '/es/faq' },
          { text: 'Abrir App', link: 'https://app.molpub.online' },
        ],
        sidebar: [
          {
            text: 'Comenzar',
            items: [
              { text: '¿Qué es Molecular?', link: '/es/start/what-is-molecular' },
              { text: 'Cómo funciona', link: '/es/start/how-it-works' },
              { text: 'Inicio rápido', link: '/es/start/quick-start' },
            ],
          },
          {
            text: 'Guías de uso diario',
            items: [
              { text: 'Cuenta, Dispositivos y Seguridad', link: '/es/guide/account-and-security' },
              { text: 'Página Pública y Reservas', link: '/es/guide/storefront-and-bookings' },
              { text: 'Espacios Grupales y Permisos', link: '/es/guide/groups-and-permissions' },
              { text: 'Archivos P2P (Disco P2P del Navegador)', link: '/es/guide/p2p-files' },
              { text: 'Documentos y Wiki Colaborativa', link: '/es/guide/docs-and-wiki' },
              { text: 'Feed, Chats en Vivo y Apps', link: '/es/guide/feed-chats-and-apps' },
            ],
          },
          {
            text: 'Casos de uso',
            items: [
              { text: 'Negocio o Práctica Independiente', link: '/es/use-cases/service-business' },
              { text: 'Aula y Grupo de Estudio', link: '/es/use-cases/classroom-and-study-group' },
              { text: 'Hogar Familiar y Equipo Pequeño', link: '/es/use-cases/family-and-team' },
            ],
          },
          {
            text: 'Próximamente',
            items: [
              { text: 'Nodo Compañero de Sincronización', link: '/es/coming-soon/companion-node' },
              { text: 'Llamadas de Audio P2P y Pantalla', link: '/es/coming-soon/audio-calls' },
              { text: 'Directorios, RSS y Fediverso', link: '/es/coming-soon/directories-and-syndication' },
            ],
          },
          {
            text: 'Ayuda',
            items: [{ text: 'Solución de problemas y Preguntas frecuentes', link: '/es/faq' }],
          },
        ],
        footer: {
          message: 'Espacios digitales local-first y salas grupales privadas.',
          copyright: FOOTER_COPYRIGHT,
        },
      },
    },
  },
});
