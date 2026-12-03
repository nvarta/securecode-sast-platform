// Tiny API client for the SecureCode backend.
const BASE = import.meta.env.VITE_API_URL || '/api/v1'

export function setToken(token) {
  if (token) localStorage.setItem('sc_token', token)
  else localStorage.removeItem('sc_token')
}

export function getToken() {
  return localStorage.getItem('sc_token')
}

async function request(path, { method = 'GET', body, auth = true } = {}) {
  const headers = { 'Content-Type': 'application/json' }
  if (auth) {
    const token = getToken()
    if (token) headers.Authorization = `Bearer ${token}`
  }
  const response = await fetch(`${BASE}${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  })
  if (response.status === 204) return null
  const data = await response.json().catch(() => ({}))
  if (!response.ok) {
    const error = new Error(data.message || data.detail || `Request failed (${response.status})`)
    error.status = response.status
    error.code = data.error
    throw error
  }
  return data
}

export const api = {
  register: (payload) => request('/auth/register', { method: 'POST', body: payload, auth: false }),
  login: (payload) => request('/auth/login', { method: 'POST', body: payload, auth: false }),
  me: () => request('/auth/me'),
  stats: () => request('/scans/stats'),
  scans: (params = {}) => {
    const query = new URLSearchParams(params).toString()
    return request(`/scans${query ? `?${query}` : ''}`)
  },
  scanCode: (payload) => request('/scans/code', { method: 'POST', body: payload }),
  upload: (file, language) => {
    const form = new FormData()
    form.append('file', file)
    if (language) form.append('language', language)
    return fetch(`${BASE}/scans/upload`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${getToken()}` },
      body: form,
    }).then(async (response) => {
      const data = await response.json().catch(() => ({}))
      if (!response.ok) throw new Error(data.message || data.detail || 'Upload failed')
      return data
    })
  },
  getScan: (id) => request(`/scans/${id}`),
  deleteScan: (id) => request(`/scans/${id}`, { method: 'DELETE' }),
  projects: () => request('/projects'),
  rules: () => request('/scans/rules', { auth: false }),
  languages: () => request('/scans/supported-languages', { auth: false }),
}
