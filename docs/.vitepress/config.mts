import { defineConfig } from 'vitepress';
import { withMermaid } from 'vitepress-plugin-mermaid';

const base = '/sudarshan/';

export default withMermaid(
  defineConfig({
    title: 'Sudarshan',
    description: 'Enterprise Security Framework for Java 21, Spring Boot 4.2.1, and Keycloak',
    lang: 'en-US',
    base,
    cleanUrls: true,
    lastUpdated: true,
    srcExclude: ['**/Overview.md', '**/Development-Plan.md'],
    head: [
      ['link', { rel: 'icon', href: `${base}favicon.ico`, sizes: 'any' }],
      ['link', { rel: 'icon', type: 'image/svg+xml', href: `${base}logo.svg` }],
      ['meta', { name: 'theme-color', content: '#0f766e' }],
    ],
    vite: {
      optimizeDeps: {
        include: ['mermaid', 'fastdom', 'fastdom/extensions/fastdom-promised.js'],
      },
    },
    themeConfig: {
      logo: `${base}logo.svg`,
      siteTitle: 'Sudarshan ESF',
      search: {
        provider: 'local',
      },
      nav: [
        { text: 'Getting Started', link: '/getting-started' },
        { text: 'Architecture', link: '/architecture' },
        { text: 'Configuration', link: '/configuration' },
        { text: 'Guides', link: '/guides' },
        { text: 'Observability', link: '/observability' },
        { text: 'API Reference', link: '/api-reference' },
        { text: 'Compatibility', link: '/compatibility' },
      ],
      sidebar: [
        {
          text: 'Introduction',
          items: [
            { text: 'Overview', link: '/' },
            { text: 'Getting Started & Upgrades', link: '/getting-started' },
          ],
        },
        {
          text: 'Design & Reference',
          items: [
            { text: 'Architecture', link: '/architecture' },
            { text: 'Configuration Reference', link: '/configuration' },
            { text: 'API Reference (OpenAPI)', link: '/api-reference' },
            { text: 'Compatibility & Verification', link: '/compatibility' },
          ],
        },
        {
          text: 'Operations & Integrations',
          items: [
            { text: 'Integration Guides', link: '/guides' },
            { text: 'Observability & Grafana', link: '/observability' },
          ],
        },
      ],
      outline: {
        level: [2, 3],
        label: 'On this page',
      },
      footer: {
        message: 'Released under the Apache License 2.0.',
        copyright: 'Sudarshan Enterprise Security Framework',
      },
      docFooter: {
        prev: 'Previous page',
        next: 'Next page',
      },
    },
    mermaid: {
      theme: 'neutral',
      securityLevel: 'strict',
    },
    mermaidPlugin: {
      class: 'sudarshan-mermaid',
    },
  }),
);
