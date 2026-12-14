import { apiClient } from '@/api/client'
import type { EventInvestigation, EventListResponse, EventQuery } from '@/api/types'

export async function listEvents(query: EventQuery): Promise<EventListResponse> {
  const params: Record<string, string | number | boolean> = {
    page: query.page,
    page_size: query.page_size,
  }
  if (query.label) params.label = query.label
  if (query.event_type) params.event_type = query.event_type
  if (query.attack_type) params.attack_type = query.attack_type
  if (query.source) params.source = query.source
  if (query.src_ip) params.src_ip = query.src_ip
  if (query.detection_task_id) params.detection_task_id = query.detection_task_id
  if (query.severity_min !== undefined) params.severity_min = query.severity_min
  if (query.severity_max !== undefined) params.severity_max = query.severity_max
  if (query.start_time) params.start_time = query.start_time
  if (query.end_time) params.end_time = query.end_time
  if (query.end_time_exclusive) params.end_time_exclusive = true

  const { data } = await apiClient.get<EventListResponse>('/events', { params })
  return data
}

export async function getEventInvestigation(eventId: string): Promise<EventInvestigation> {
  return (await apiClient.get<EventInvestigation>(`/events/${encodeURIComponent(eventId)}/investigation`)).data
}

export async function getEngineEvidence(eventId: string) {
  return (await apiClient.get<{ available: boolean; content: string | null; reason: string | null }>(
    `/events/${encodeURIComponent(eventId)}/evidence`,
  )).data
}
