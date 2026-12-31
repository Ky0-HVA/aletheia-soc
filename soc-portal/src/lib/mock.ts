export async function simulate(_request: Request): Promise<Response> {
  return new Response(null, { status: 404 })
}
