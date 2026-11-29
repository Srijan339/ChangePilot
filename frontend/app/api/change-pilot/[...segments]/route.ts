import { loadAuthEnvironment } from "@/lib/auth-config"
import {
  getApiIdentity,
  resolveBackendOperation,
  sendBackendOperation,
} from "@/lib/change-pilot-api"

type RouteContext = { params: Promise<{ segments: string[] }> }

function error(status: number, code: string, message: string, headers?: HeadersInit): Response {
  return Response.json({ error: { code, message } }, { status, headers })
}

function originAllowed(request: Request, method: string): boolean {
  let configuredOrigin: string
  try {
    configuredOrigin = loadAuthEnvironment().authUrl.origin
  } catch {
    return false
  }
  const originHeader = request.headers.get("origin")
  if (originHeader) {
    try {
      if (new URL(originHeader).origin !== configuredOrigin) return false
    } catch {
      return false
    }
  } else if (method === "POST") {
    return false
  }
  const fetchSite = request.headers.get("sec-fetch-site")
  if (fetchSite && fetchSite !== "same-origin") return false
  return true
}

async function readJsonBody(request: Request): Promise<unknown | Response> {
  const contentType = request.headers.get("content-type")?.split(";", 1)[0].trim().toLowerCase()
  if (contentType !== "application/json") {
    return error(415, "UNSUPPORTED_MEDIA_TYPE", "Requests must use application/json.")
  }
  const declaredLength = Number(request.headers.get("content-length") ?? "0")
  if (Number.isFinite(declaredLength) && declaredLength > 32_768) {
    return error(413, "PAYLOAD_TOO_LARGE", "Request payload is too large.")
  }
  let raw: string
  try {
    raw = await request.text()
  } catch {
    return error(400, "INVALID_JSON", "Request payload is invalid.")
  }
  if (raw.length > 32_768) return error(413, "PAYLOAD_TOO_LARGE", "Request payload is too large.")
  try {
    return JSON.parse(raw) as unknown
  } catch {
    return error(400, "INVALID_JSON", "Request payload is invalid.")
  }
}

async function handle(request: Request, context: RouteContext): Promise<Response> {
  const method = request.method.toUpperCase()
  if (!originAllowed(request, method)) {
    return error(403, "CSRF_REJECTED", "The request origin is not allowed.")
  }

  const identity = await getApiIdentity(request)
  if (identity instanceof Response) return identity

  let body: unknown
  if (method === "POST") {
    const parsed = await readJsonBody(request)
    if (parsed instanceof Response) return parsed
    body = parsed
  }

  const { segments } = await context.params
  if (!Array.isArray(segments) || segments.length < 1 || segments.some((part) => !part || part === "." || part === "..")) {
    return error(404, "NOT_FOUND", "The requested ChangePilot operation was not found.")
  }
  const operation = resolveBackendOperation(method, segments, new URL(request.url), identity, body)
  if (operation instanceof Response) return operation
  return sendBackendOperation(identity, operation)
}

export function GET(request: Request, context: RouteContext): Promise<Response> {
  return handle(request, context)
}

export function POST(request: Request, context: RouteContext): Promise<Response> {
  return handle(request, context)
}

export function PUT(request: Request, context: RouteContext): Promise<Response> {
  return handle(request, context)
}

export function PATCH(request: Request, context: RouteContext): Promise<Response> {
  return handle(request, context)
}

export function DELETE(request: Request, context: RouteContext): Promise<Response> {
  return handle(request, context)
}
