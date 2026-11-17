import { apiClient } from '@/api/client'
import type { EventListResponse, EventQuery } from '@/api/types'

export async function listEvents(query: EventQuery): Promise<EventListResponse> {
  const params: Record<string, string | number> = {
    page: query.page,
    page_size: query.page_size,
  }
  if (query.label) params.label = query.label
  if (query.event_type) params.event_type = query.event_type
  if (query.source) params.source = query.source
  if (query.src_ip) params.src_ip = query.src_ip
  if (query.detection_task_id) params.detection_task_id = query.detection_task_id
  if (query.severity_min !== undefined) params.severity_min = query.severity_min
  if (query.severity_max !== undefined) params.severity_max = query.severity_max
  if (query.start_time) params.start_time = query.start_time
  if (query.end_time) params.end_time = query.end_time

  const { data } = await apiClient.get<EventListResponse>('/events', { params })
  return data
}
