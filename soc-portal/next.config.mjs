import { dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = dirname(fileURLToPath(import.meta.url))
const standalone = process.env.PORTAL_STANDALONE === '1'

const config = {
  devIndicators: false,
  agentRules: false,
  poweredByHeader: false,
  productionBrowserSourceMaps: false,
  serverExternalPackages: process.env.NODE_ENV === 'development' ? ['msw'] : [],
  ...(standalone
    ? {
        output: 'standalone',
        outputFileTracingRoot: root,
        outputFileTracingExcludes: {
          '*': ['./src/**/*.ts', './src/**/*.tsx', './src/generated/**'],
        },
      }
    : {}),
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'Referrer-Policy', value: 'no-referrer' },
          { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },
          { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
          { key: 'Cross-Origin-Opener-Policy', value: 'same-origin' },
          {
            key: 'Content-Security-Policy',
            value:
              "default-src 'self'; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'" +
              (process.env.NODE_ENV === 'development' ? " 'unsafe-eval'" : ''),
          },
        ],
      },
    ]
  },
}
export default config
