'use client'
import { NextIntlClientProvider } from 'next-intl'
import {
  useRef,
  createContext,
  useContext,
  useCallback,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react'
import { usePathname, useSearchParams } from 'next/navigation'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import {
  LayoutDashboard,
  Search,
  ShieldCheck,
  FolderOpen,
  ShieldAlert,
  History,
  DatabaseZap,
  Sliders,
  Moon,
  Sun,
  CircleHelp,
  FlaskConical,
  UserRound,
} from 'lucide-react'
import { reader, Failure } from '@/lib/read'
import type { Answer } from '@/lib/contracts'
import { Problem, Wait, Drawer, useText, visible } from './common'
type Session = Answer<'getSession'>
type Portal = {
  mock: boolean
  api: ReturnType<typeof reader>
  user: Session
  prefix: readonly unknown[]
  href: (path: string) => string
}
const Context = createContext<Portal | null>(null)
export function usePortal() {
  const ctx = useContext(Context)
  if (!ctx) throw Error('No session')
  return ctx
}
export function Shell({ mock, login, children }: { mock: boolean; login: string; children: ReactNode }) {
  const [en, locale] = useState(false)
  const [light, setLight] = useState(false)
  const query = useSearchParams()
  const scenario = mock ? (query.get('mock') ?? '') : ''
  useEffect(() => {
    document.documentElement.lang = en ? 'en' : 'vi'
    document.documentElement.dataset.theme = light ? 'light' : 'dark'
  }, [en, light])
  return (
    <NextIntlClientProvider timeZone="UTC" locale={en ? 'en' : 'vi'} messages={{}}>
      {mock || login ? (
        <SessionGate
          login={login}
          mock={mock}
          key={scenario}
          scenario={scenario}
          controls={
            <>
              <button onClick={() => locale(!en)}>{en ? 'VI' : 'EN'}</button>
              <button aria-label={en ? 'Color mode' : 'Đổi giao diện'} onClick={() => setLight(!light)}>
                {light ? <Moon /> : <Sun />}
              </button>
            </>
          }
        >
          {children}
        </SessionGate>
      ) : (
        <main>Chưa có backend</main>
      )}
    </NextIntlClientProvider>
  )
}

function SessionGate({
  login,
  mock,
  scenario,
  children,
  controls,
}: {
  login: string
  mock: boolean
  scenario: string
  children: ReactNode
  controls: ReactNode
}) {
  const [client] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            retry: false,
            staleTime: Infinity,
            gcTime: 0,
            refetchOnWindowFocus: false,
            refetchOnReconnect: false,
            networkMode: 'always',
          },
        },
      }),
  )
  const [user, setUser] = useState<Session>()
  const [failure, fail] = useState<unknown>()
  const [help, showHelp] = useState(false)
  const [reload, request] = useState(0)
  const path = usePathname()
  const labView = useSearchParams().get('view') === 'lab' && path === '/ingestion'
  const t = useText()
  const identity = useRef('')
  const signedOut = useCallback(() => {
    identity.current = ''
    client.clear()
    setUser(undefined)
    fail(new Failure(401))
  }, [client])
  const api = useMemo(() => reader(scenario, signedOut), [scenario, signedOut])
  useEffect(() => {
    let ctrl = new AbortController(),
      alive = true
    function load() {
      ctrl.abort()
      ctrl = new AbortController()
      const { signal } = ctrl
      api
        .session(signal)
        .then((next) => {
          if (!alive || signal.aborted) return
          if (JSON.stringify(next) !== identity.current) {
            identity.current = JSON.stringify(next)
            client.clear()
            setUser(next)
          }
          fail(undefined)
        })
        .catch((e) => {
          if (!signal.aborted && alive) {
            identity.current = ''
            client.clear()
            setUser(undefined)
            fail(e)
          }
        })
    }
    load()
    const restore = (e: PageTransitionEvent) => {
      if (e.persisted) window.location.reload()
    }
    const interval = mock ? undefined : window.setInterval(load, 55000)
    window.addEventListener('pageshow', restore)
    window.addEventListener('focus', load)
    return () => {
      alive = false
      ctrl.abort()
      window.clearInterval(interval)
      window.removeEventListener('pageshow', restore)
      window.removeEventListener('focus', load)
    }
  }, [api, client, reload, mock])
  const prefix = user ? [user.tenants, user.user_uuid, user.role] : []
  const href = (url: string) =>
    scenario ? url + (url.includes('?') ? '&' : '?') + 'mock=' + encodeURIComponent(scenario) : url
  const links = [
    ['core', '/dashboard', 'Dashboard', LayoutDashboard, ['/dashboard']],
    ['core', '/cases', t('Case & Alert', 'Cases & Alerts'), FolderOpen, ['/cases', '/alerts']],
    ['core', '/search', t('Tìm kiếm và Threat Hunting', 'Search & Hunting'), Search, ['/search', '/hunting']],
    ['preview', '/vulnerabilities', t('Lỗ hổng', 'Vulnerabilities'), ShieldAlert, ['/vulnerabilities']],
    ['preview', '/ingestion', t('Log & Parser', 'Log & Parser'), DatabaseZap, ['/ingestion', '/environment']],
    [
      'preview',
      '/detections',
      t('Sigma & Playbook', 'Sigma & Playbook'),
      Sliders,
      ['/detections', '/integrations'],
    ],
    [
      'core',
      '/admin/audit',
      t('Nhật ký', 'Audit'),
      History,
      ['/admin/audit', '/admin/access', '/admin/privileged-audit', '/admin/environment'],
    ],
  ] as const
  return (
    <QueryClientProvider client={client}>
      <a className="skip" href="#main">
        {t('Đến nội dung', 'Skip to content')}
      </a>
      <header>
        <div className="top">
          <a className="brand" href={href('/dashboard')}>
            <ShieldCheck />
            Aletheia <span>SOC</span>
          </a>
          {user && (
            <nav aria-label={t('Điều hướng chính', 'Primary navigation')}>
              {links
                .filter(([scope, url]) => mock || (scope === 'core' && url !== '/search'))
                .map(([scope, url, label, Icon, matches]) => (
                  <a
                    href={href(url)}
                    key={url}
                    data-scope={scope}
                    aria-current={matches.some((m) => path.startsWith(m)) ? 'page' : undefined}
                  >
                    <Icon />
                    <span className="nav-label">{label}</span>
                    <span className="nav-short" aria-hidden="true">
                      {url === '/search'
                        ? t('Tìm kiếm', 'Search')
                        : url === '/cases'
                          ? 'Case'
                          : url === '/vulnerabilities'
                            ? t('Lỗ hổng', 'Vuln')
                            : url === '/ingestion'
                              ? 'Log'
                              : url === '/detections'
                                ? t('Rule', 'Rules')
                                : label}
                    </span>
                  </a>
                ))}
            </nav>
          )}
          <div className="tools">
            <span className="mock">
              {mock ? <FlaskConical /> : <ShieldCheck />}
              {!mock ? t('Chỉ đọc', 'Read-only') : labView ? t('Phiên mock', 'Mock session') : 'Mock'}
            </span>
            {controls}
            <button aria-label={t('Trợ giúp', 'Help')} onClick={() => showHelp(true)}>
              <CircleHelp />
            </button>
            {user && (
              <div className="user">
                <UserRound />
                <div>
                  {visible(user.login)}
                  <small>
                    {user.role} · {user.tenants.join(', ')}
                  </small>
                </div>
              </div>
            )}
          </div>
        </div>
      </header>
      <main id="main">
        {failure ? (
          <section>
            <Problem error={failure} retry={() => request((v) => v + 1)} />
            {login && failure instanceof Failure && failure.status === 401 && (
              <a className="link" href={login}>
                {t('Đăng nhập DFIR-IRIS', 'Sign in to DFIR-IRIS')}
              </a>
            )}
            {failure instanceof Failure && failure.status === 403 && (
              <p>
                {t(
                  'Tài khoản cần đúng một nhóm trong SOC Analysts, SOC Leads, SOC Engineers.',
                  'Exactly one SOC group is required.',
                )}{' '}
                DFIR-IRIS
              </p>
            )}
          </section>
        ) : !user ? (
          <Wait />
        ) : !user.tenants.length ? (
          <section>
            {t('Tài khoản chưa được gán khách hàng nào trong DFIR-IRIS', 'No IRIS customer assigned')}
          </section>
        ) : (
          <Context.Provider key={JSON.stringify(prefix)} value={{ api, user, prefix, href, mock }}>
            {children}
          </Context.Provider>
        )}
      </main>
      {help && (
        <Drawer title={t('Trợ giúp', 'Help')} close={() => showHelp(false)}>
          <p>
            {!mock
              ? t('Chỉ đọc. Ghi kết luận trong DFIR-IRIS.', 'Read-only. Record verdicts in DFIR-IRIS.')
              : t(
                  'Dữ liệu mô phỏng. Ghi kết luận chính thức trong DFIR-IRIS.',
                  'Synthetic data. No backend. Record real verdicts in DFIR-IRIS.',
                )}
          </p>
          <p>
            {t(
              'Mở “Vì sao mở Case?” để xem nguồn và Rule. Chọn một mốc trên Timeline để xem đường đi. Bấm L1, L2… để mở log gốc.',
              'Open “Why this case?” for the source and rule. Select a timeline event to highlight its path. Open L1, L2… for the original log.',
            )}
          </p>
          <p>
            {t(
              '“Có nguồn” đếm ô quyết định có đủ dòng trích đọc được. BLIND là thiếu dữ liệu. Bản nháp sẽ mất khi tải lại trang hoặc rời Case.',
              'Cited counts deciding cells with readable citations. BLIND means data is missing. Drafts expire on reload or when you leave the case.',
            )}
          </p>
        </Drawer>
      )}
    </QueryClientProvider>
  )
}
