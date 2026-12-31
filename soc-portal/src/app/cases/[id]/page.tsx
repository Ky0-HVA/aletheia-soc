import { Workspace } from '@/ui/workspace'
export default async function CasePage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params
  return <Workspace key={id} id={id} />
}
