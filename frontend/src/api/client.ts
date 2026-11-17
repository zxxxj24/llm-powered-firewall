import axios from 'axios'

const baseURL = import.meta.env.VITE_API_BASE_URL || '/api/v1'

export const apiClient = axios.create({
  baseURL,
  timeout: 10000,
  headers: {
    Accept: 'application/json',
  },
})

interface ApiErrorEnvelope {
  error?: {
    code?: string
    message?: string
  }
}

export function getApiErrorMessage(error: unknown): string {
  if (axios.isAxiosError(error)) {
    if (error.code === 'ECONNABORTED') {
      return '请求超时，请检查后端服务是否可用。'
    }
    if (!error.response) {
      return '无法连接后端 API，请确认服务已启动。'
    }
    const data = error.response.data as ApiErrorEnvelope | undefined
    if (data?.error?.message) {
      return data.error.message
    }
    return `请求失败（HTTP ${error.response.status}）。`
  }
  if (error instanceof Error) {
    return error.message
  }
  return '未知请求错误。'
}

export { baseURL as apiBaseUrl }
