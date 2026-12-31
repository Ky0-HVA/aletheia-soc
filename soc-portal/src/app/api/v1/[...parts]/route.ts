import { forward } from '@/lib/backend'
export const dynamic = 'force-dynamic'
export async function GET(request: Request) {
  // Guard the import itself so webpack drops the entire fixture graph.
  if (process.env.NODE_ENV === 'development' && process.env.PORTAL_MOCK === '1') {
    const { simulate } = await import('@/lib/mock')
    const response = await simulate(request)
    response.headers.set('Cache-Control', 'no-store')
    return response
  }
  return forward(request)
}
