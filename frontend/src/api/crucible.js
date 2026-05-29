import axios from 'axios'

const BASE = '/api'

export const getFindings = (sessionId = null, severity = null) => {
  const params = {}
  if (sessionId) params.session_id = sessionId
  if (severity)  params.severity   = severity
  return axios.get(`${BASE}/findings`, { params })
}

export const getFinding    = (id) => axios.get(`${BASE}/findings/${id}`)
export const deleteFinding = (id) => axios.delete(`${BASE}/findings/${id}`)
export const getStats      = ()   => axios.get(`${BASE}/findings/stats`)
export const getSessions   = ()   => axios.get(`${BASE}/sessions`)
export const getSession    = (id) => axios.get(`${BASE}/sessions/${id}`)

export const analyseNmap = (file) => {
  const form = new FormData()
  form.append('file', file)
  return axios.post(`${BASE}/analyse/nmap`, form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}

export const analyseBurp = (file) => {
  const form = new FormData()
  form.append('file', file)
  return axios.post(`${BASE}/analyse/burp`, form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}

export const analyseManual  = (text)      => axios.post(`${BASE}/analyse/manual`, { text })
export const buildKillChain = (sessionId) => axios.post(`${BASE}/analyse/killchain`, { session_id: sessionId })
export const getReports     = ()          => axios.get(`${BASE}/reports`)
export const generateReport = (sessionId) => axios.post(`${BASE}/reports/generate`, { session_id: sessionId })
export const healthCheck    = ()          => axios.get(`${BASE}/health`)
