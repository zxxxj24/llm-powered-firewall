import { apiClient } from './client'

export interface ProtectedRoute {
  route_group: string
  requests: number
  trusted_session_requests: number
  waf_complete_requests: number
  status_counts: Record<string, number>
  baseline_peer_sessions: number
  baseline_p95_per_half: number | null
  affected_previously_healthy_sessions: number
  investigate_service_fault: boolean
  deviating_sessions: number
}

export interface ProtectedService {
  service_id: string
  observed_at: string
  window_seconds: number
  baseline_seconds: number
  truncated: boolean
  routes: ProtectedRoute[]
}

export async function getProtectedService() {
  const response = await apiClient.get<ProtectedService>('/protected-services')
  return response.data
}
