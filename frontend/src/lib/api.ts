import type { User } from "./types";

const BASE = import.meta.env.VITE_API_BASE || "/api/v1";

export class ApiError extends Error {
  status: number;
  detail: unknown;

  constructor(status: number, detail: unknown) {
    super(typeof detail === "string" ? detail : JSON.stringify(detail));
    this.status = status;
    this.detail = detail;
  }
}

export const tokens = {
  get access(): string {
    return localStorage.getItem("cnx.access") ?? "";
  },
  get refresh(): string {
    return localStorage.getItem("cnx.refresh") ?? "";
  },
  set(access: string, refresh?: string) {
    localStorage.setItem("cnx.access", access);
    if (refresh) localStorage.setItem("cnx.refresh", refresh);
  },
  clear() {
    localStorage.removeItem("cnx.access");
    localStorage.removeItem("cnx.refresh");
  },
};

let inFlightRefresh: Promise<boolean> | null = null;

async function refreshSession(): Promise<boolean> {
  if (inFlightRefresh) return inFlightRefresh;
  inFlightRefresh = (async () => {
    const token = tokens.refresh;
    if (!token) return false;
    try {
      const resp = await fetch(`${BASE}/auth/refresh`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: token }),
      });
      if (!resp.ok) return false;
      const data = (await resp.json()) as { access_token: string; refresh_token: string };
      tokens.set(data.access_token, data.refresh_token);
      return true;
    } catch {
      return false;
    } finally {
      setTimeout(() => {
        inFlightRefresh = null;
      }, 0);
    }
  })();
  return inFlightRefresh;
}

function describeError(payload: unknown, status: number): unknown {
  if (typeof payload === "object" && payload !== null && "detail" in payload) {
    return (payload as { detail: unknown }).detail;
  }
  return payload ?? `HTTP ${status}`;
}

async function request<T>(path: string, options: RequestInit = {}, allowRetry = true): Promise<T> {
  const headers = new Headers(options.headers);
  if (tokens.access) headers.set("Authorization", `Bearer ${tokens.access}`);
  if (options.body && !(options.body instanceof FormData)) headers.set("Content-Type", "application/json");

  const resp = await fetch(`${BASE}${path}`, { ...options, headers });

  if (resp.status === 401 && allowRetry && tokens.refresh) {
    if (await refreshSession()) return request<T>(path, options, false);
    tokens.clear();
  }
  if (resp.status === 204) return undefined as T;

  const raw = await resp.text();
  let payload: unknown = raw;
  try {
    payload = raw ? JSON.parse(raw) : null;
  } catch {
    /* plain-text response */
  }
  if (!resp.ok) throw new ApiError(resp.status, describeError(payload, resp.status));
  return payload as T;
}

export const api = {
  get: <T>(path: string) => request<T>(path),
  post: <T>(path: string, body?: unknown) =>
    request<T>(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) }),
  patch: <T>(path: string, body: unknown) => request<T>(path, { method: "PATCH", body: JSON.stringify(body) }),
  del: <T>(path: string) => request<T>(path, { method: "DELETE" }),
  upload: <T>(path: string, form: FormData) => request<T>(path, { method: "POST", body: form }),
};

export async function signIn(username: string, password: string, otp?: string): Promise<User> {
  const data = await api.post<{ access_token: string; refresh_token: string; user: User }>("/auth/login", {
    username,
    password,
    otp: otp || undefined,
  });
  tokens.set(data.access_token, data.refresh_token);
  return data.user;
}

export async function downloadFile(path: string, filename: string): Promise<void> {
  const resp = await fetch(`${BASE}${path}`, { headers: { Authorization: `Bearer ${tokens.access}` } });
  if (!resp.ok) throw new ApiError(resp.status, `تعذّر التنزيل (${resp.status})`);
  const blob = await resp.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

export function errorText(error: unknown): string {
  if (error instanceof ApiError) {
    if (Array.isArray(error.detail)) {
      return error.detail
        .map((item) => (typeof item === "object" && item !== null && "msg" in item ? String((item as { msg: unknown }).msg) : String(item)))
        .join(" · ");
    }
    return typeof error.detail === "string" ? error.detail : error.message;
  }
  return error instanceof Error ? error.message : "حدث خطأ غير متوقع";
}
