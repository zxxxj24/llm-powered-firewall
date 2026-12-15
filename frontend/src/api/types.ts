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
  collector: string | null
  action: string | null
  verdict: string | null
  disposition: string | null
  analysis_status: string | null
  event_confidence: number | null
  policy_id: string | null
  raw_ref: string | null
  suricata_flow_id: string | null
  zeek_uid: string | null
  coraza_transaction_id: string | null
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
  attack_type?: string
  source?: string
  src_ip?: string
  detection_task_id?: string
  severity_min?: number
  severity_max?: number
  start_time?: string
  end_time?: string
  end_time_exclusive?: boolean
}

export interface EventInvestigation {
  event: SecurityEvent
  request_id: string | null
  web_review_id: string | null
  control_id: string | null
  review_action: string | null
  review_reason: string | null
  review_assessment: string | null
  reviewed_at: string | null
}

export interface ThreatBucket {
  starts_at: string
  ends_at: string
  attacks: number
  behavioral_alerts: number
  waf_rejections: number
}

export type ThreatWindow = '24h' | '7d' | '30d'

export interface ThreatActivity {
  window: ThreatWindow
  starts_at: string
  generated_at: string
  buckets: ThreatBucket[]
  attack_types: Record<string, number>
  attack_sources: Record<string, number>
  by_severity: Record<string, number>
  total_events: number
  high_severity_attacks: number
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
