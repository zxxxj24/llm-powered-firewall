export type DetectionEngine = 'suricata' | 'zeek' | 'coraza'
export type DetectionInputType = 'pcap' | 'http'
export type DetectionTaskStatus = 'pending' | 'running' | 'succeeded' | 'failed'

export interface HttpRequestSpec {
  method: 'GET' | 'POST'
  path: string
  query: Record<string, string>
  headers: Record<string, string>
  cookies: Record<string, string>
  body?: string | null
  content_type?: string
  json_body?: Record<string, unknown> | null
  form_body?: Record<string, string> | null
}

export interface DetectionTask {
  task_id: string
  engine: DetectionEngine
  input_type: DetectionInputType
  input_reference: string
  status: DetectionTaskStatus
  started_at: string | null
  finished_at: string | null
  engine_version: string | null
  raw_output_path: string
  parsed_event_count: number
  alert_count: number
  error_message: string | null
  run_metadata: Record<string, unknown> | null
  created_at: string
}

export interface DetectionTaskCreate {
  engine: DetectionEngine
  input_type: DetectionInputType
  pcap_file?: string
  http?: HttpRequestSpec
}

export interface DetectionTaskList {
  items: DetectionTask[]
  total: number
}

export interface EngineStatus {
  engine: DetectionEngine
  status: 'up' | 'down' | 'degraded'
  version: string | null
  rules_loaded: boolean | null
  detail: string | null
  checked_at: string
}

export interface RawLogFile {
  name: string
  size: number
}

export interface TaskLogs {
  task_id: string
  file: string | null
  files: RawLogFile[]
  offset: number
  limit: number
  total_size: number
  content: string
  truncated: boolean
}

export interface SampleFile {
  name: string
  size: number
}
