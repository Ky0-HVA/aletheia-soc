import '@fontsource-variable/inter'
import '@fontsource-variable/jetbrains-mono'
import './styles.css'
import './workspace.css'
import './dashboard.css'
import './operations.css'
import './case-flow.css'
import './triage.css'
import { signInUrl } from '@/lib/backend'
import { connection } from 'next/server'
import { Shell } from '@/ui/shell'
import { Suspense } from 'react'
export const metadata = { title: 'Aletheia · SOC Portal', robots: 'noindex,nofollow' }
export default async function Layout({ children }: { children: React.ReactNode }) {
  await connection()
  const mock = process.env.NODE_ENV === 'development' && process.env.PORTAL_MOCK === '1'
  return (
    <html lang="vi">
      <body>
        <Suspense>
          <Shell mock={mock} login={mock ? '' : signInUrl()}>
            {children}
          </Shell>
        </Suspense>
      </body>
    </html>
  )
}
