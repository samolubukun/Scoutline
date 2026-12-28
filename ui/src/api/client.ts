export class ApiError extends Error {
  status: number;
  handled = false;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export const MUST_CHANGE_MSG = 'choose your own password first';

let authHandlers: {
  onUnauthorized?: (msg: string) => void;
  onMustChange?: () => void;
} = {};

export function setAuthHandlers(h: typeof authHandlers) {
  authHandlers = h;
}

export async function api<T>(method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  const init: RequestInit = { method, credentials: 'same-origin', headers };

  if (method !== 'GET') {
    headers['X-Scoutline'] = '1';
    headers['Content-Type'] = 'application/json';
    if (body !== undefined) {
      init.body = JSON.stringify(body);
    }
  }

  let res: Response;
  try {
    res = await fetch(path, init);
  } catch {
    throw new ApiError(0, 'Unable to reach the Scoutline server. Verify the process is active and retry.');
  }

  let data: unknown = null;
  if ((res.headers.get('Content-Type') || '').includes('application/json')) {
    try {
      data = await res.json();
    } catch {
      data = null;
    }
  }

  if (!res.ok) {
    const errObj = data && typeof data === 'object' ? (data as { error?: unknown }) : null;
    const msg =
      errObj && typeof errObj.error === 'string' && errObj.error
        ? errObj.error
        : `Request failed (${res.status} ${res.statusText}).`;
    const err = new ApiError(res.status, msg);

    if (res.status === 401 && path !== '/api/v1/auth/login' && path !== '/api/v1/auth/password' && path !== '/api/v1/auth/me') {
      err.handled = true;
      authHandlers.onUnauthorized?.(msg);
    } else if (res.status === 403 && msg === MUST_CHANGE_MSG) {
      err.handled = true;
      authHandlers.onMustChange?.();
    }
    throw err;
  }

  return data as T;
}

export async function optionalApi<T>(path: string): Promise<{ data?: T; missing?: boolean }> {
  try {
    return { data: await api<T>('GET', path) };
  } catch (e) {
    if (e instanceof ApiError && (e.status === 404 || e.status === 405)) {
      return { missing: true };
    }
    throw e;
  }
}
