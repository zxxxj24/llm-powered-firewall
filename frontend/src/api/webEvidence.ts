import { apiClient } from './client'

export interface FieldEvidence {
  source: string
  request_ids: string[]
}

export interface ReviewEvidence {
  anchor_request_id: string | null
  snapshot_at: string | null
  summary_hash: string | null
  fields: Record<string, FieldEvidence> | null
  values: Record<string, number | boolean | string | number[] | null>
  requests: RequestEvidence[]
  referenced_requests: number
  status: string
  recommendation: string | null
  decision_action: string | null
  validation_result: string | null
  decided_at: string | null
  control_id: string | null
}

export interface OutcomeEvidence {
  state: 'unrecorded' | 'pending' | 'conflict' | 'confirmed'
  request_id: string | null
  observed_at: string | null
  ingress_status: number | null
  application_status: number | null
  route_group: string | null
}

export interface ControlEvidenceRow {
  control_id: string
  state: string
  approved_at: string
  review_id: string | null
}

type WafState = 'no_match' | 'matched' | 'interrupted' | 'incomplete' | 'missing'

export interface ApprovalSample {
  request_id: string
  is_anchor: boolean
  application: RequestEvidence['application'][number] | null
  ingress: RequestEvidence['ingress']
  waf_state: WafState
}

export interface ControlBehaviorEvidence {
  request_count: number
  first_at: string | null
  last_at: string | null
  status_counts: Record<string, number>
  route_counts: Record<string, number>
  unknown_route_count: number
  distinct_missing_resources: number
  permission_checks: number
  permission_denials: number
  waf_complete: number
  waf_matches: number
  waf_interruptions: number
  peer_sessions: number | null
  peer_5xx_sessions: number | null
  truncated: boolean
}

export interface ControlEvidence extends ControlEvidenceRow {
  service_id: string
  loaded_at: string | null
  expires_at: string
  revoked_at: string | null
  evidence_count: number
  subject_scope: 'session'
  approval: { method: 'recent_session_successes' | 'verified_web_review'; window_start: string; evidence_request_ids: string[]; checks: string[] } | null
  approval_samples: ApprovalSample[]
  behavior: ControlBehaviorEvidence | null
  first_limit_waf: WafState
  first_limit: OutcomeEvidence
  comparison: OutcomeEvidence
  recovery: OutcomeEvidence
}

export interface OperatorHttpAudit {
  request: { method?: string; uri?: string; protocol?: string; http_version?: string;
    headers?: Record<string, string[]>; body?: unknown; length?: number; [key: string]: unknown }
  response: Record<string, unknown> | null
  connection: { client_ip?: string; client_port?: number; host_ip?: string; host_port?: number }
  rule_messages: string[]
}

export interface RequestEvidence {
  request_id: string
  request_method: string | null
  request_path: string | null
  request_excerpt: { protocol: string | null; headers: Record<string, string[]>; body_bytes: number | null; query_omitted: boolean } | null
  operator_http_audit: OperatorHttpAudit | null
  operator_audit_status: 'disabled' | 'unavailable' | 'available' | null
  ingress: { status_code: number; returned_at: string; response_bytes: number | null } | null
  application: { status_code: number; handled_at: string; trusted_session: boolean; route_group: string | null;
    permission_decision: string | null; resource_ref: string | null }[]
  waf: { coraza_transaction_id: string; observed_at: string; complete: boolean; interrupted: boolean;
    rule_ids: number[] } | null
  directory: { directory_version: string; served_at: string; link_count: number } | null
}

export interface WafRejectionRow {
  coraza_transaction_id: string
  request_id: string | null
  ingress_status: number | null
  rule_ids: number[]
  observed_at: string
}

export interface WebExceptionRow {
  exception_id: string
  service_id: string
  signal: string
  route_group: string
  automation_kind: string | null
  referrer_kind: string | null
  reason: string
  created_by: string
  source_analysis_id: string | null
  created_at: string
  expires_at: string
  revoked_at: string | null
}

const evidence = '/web-evidence'
export const listEvidenceControls = async () => (await apiClient.get<ControlEvidenceRow[]>(`${evidence}/controls`)).data
export const getControlEvidence = async (id: string) => (await apiClient.get<ControlEvidence>(`${evidence}/controls/${id}`)).data
export const getReviewEvidence = async (id: string) => (await apiClient.get<ReviewEvidence>(`${evidence}/reviews/${id}`)).data
export const getRequestEvidence = async (id: string) => (await apiClient.get<RequestEvidence>(`${evidence}/requests/${id}`)).data
export const listWafRejections = async () => (await apiClient.get<WafRejectionRow[]>(`${evidence}/waf-rejections`)).data
export const listWebExceptions = async () => (await apiClient.get<WebExceptionRow[]>(`${evidence}/exceptions`)).data
export const revokeWebException = async (id: string) =>
  (await apiClient.post<WebExceptionRow>(`${evidence}/exceptions/${id}/revoke`)).data
