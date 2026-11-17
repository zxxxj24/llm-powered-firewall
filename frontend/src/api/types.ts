export type EventLabel = 'normal' | 'attack' | 'unknown'

export interface SecurityEvent {
  id: string
  event_id: string
  event_time: string
  source: string
  event_type: string
  protocol: string | null
  src_ip: string | null
  src_port: number | null
  dst_ip: string | null
  dst_port: number | null
  direction: string | null
  severity: number
  label: EventLabel
  attack_type: string | null
  raw_data: Record<string, unknown> | null
  normalized_data: Record<string, unknown> | null
  detection_task_id: string | null
  created_at: string
}

export interface EventListResponse {
  items: SecurityEvent[]
  total: number
  page: number
  page_size: number
  pages: number
}

export interface EventQuery {
  page: number
  page_size: number
  label?: EventLabel
  event_type?: string
  source?: string
  src_ip?: string
  detection_task_id?: string
  severity_min?: number
  severity_max?: number
  start_time?: string
  end_time?: string
}

export interface OverviewStats {
  total_events: number
  normal_events: number
  attack_events: number
  unknown_events: number
  by_severity: Record<string, number>
  by_event_type: Record<string, number>
  by_source: Record<string, number>
  recent_events: SecurityEvent[]
  generated_at: string
}

export interface HealthResponse {
  status: string
  service: string
  version: string
  environment: string
  timestamp: string
  uptime_seconds: number
}

export interface ReadyResponse {
  status: string
  database: string
  timestamp: string
  detail?: string | null
}
