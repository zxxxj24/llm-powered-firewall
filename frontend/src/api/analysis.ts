import axios from 'axios'
import { apiClient } from './client'

export interface WebReview {
  analysis_id: string
  event_id: string
  status: string
  event_confidence: number | null
  request_payload: ({
    schema_version: 'context-v1' | 'context-v2' | 'context-v3' | 'context-v4'
    window_seconds: number
    observed_count: number
    not_found_count: number
    distinct_not_found_paths: number
    success_count: number
    waf_coverage: 'unavailable' | 'unknown' | 'partial' | 'complete'
    waf_no_match_count?: number
    waf_matched_count?: number
    waf_unknown_count?: number
    waf_rule_ids?: number[]
    served_link_404_count?: number
    unknown_link_404_count?: number
    retired_404_count?: number
    unlisted_404_count?: number
    distinct_unlisted_paths?: number
    unlisted_span_ms?: number
    truncated: boolean
  } | {
    schema_version: 'permission-context-v1'
    window_seconds: number
    permission_denial_count: number
    distinct_denied_resources: number
    distinct_unexplained_resources: number
    expired_share_denial_count: number
    revoked_grant_denial_count: number
    permission_allowed_count: number
    truncated: boolean
  } | {
    schema_version: 'route-deviation-v1'
    window_seconds: number
    first_half_requests: number
    second_half_requests: number
    baseline_p95_per_half: number
    baseline_peer_sessions: number
    client_error_count: number
  }) | null
  response: { action: string; assessment?: string; reason: string; feature_refs: string[] } | null
  model: string | null
  decision_action: string | null
  failure_reason: string | null
  created_at: string
  started_at: string | null
  summary_at: string | null
  summary_hash: string | null
  decided_at: string | null
  anchor_request_id: string | null
  route_group: string | null
  directory_alert_event_id: string | null
  directory_version: string | null
  control_id: string | null
  control_state: string | null
  actual_action: 'rate_limit' | 'unchanged' | null
  recovery_verified: boolean
  approved_at: string | null
  loaded_at: string | null
  first_limited_at: string | null
  first_limited_request_id: string | null
  expires_at: string | null
  revoked_at: string | null
  restored_at: string | null
  restored_request_id: string | null
  inference: {
    provider: string
    duration_ms: number
    usage: { input_tokens: number; output_tokens: number; cached_input_tokens: number | null } | null
  } | null
}

export interface ComparisonMetrics {
  sessions: number
  harmful_sessions: number
  normal_sessions: number
  harmful_controlled: number
  additional_harmful: number
  normal_rate_limited: number
  normal_waf_rejected: number
  request_p95_ms: number
  review_p95_ms: number | null
  first_limit_p95_ms: number | null
  cloud_calls: number
  model_calls?: number
  model_timeouts?: number
  cloud_timeouts: number
  cloud_priced_calls: number
  input_tokens_reported: number
  output_tokens_reported: number
  cloud_cost_usd: number | null
  known_cloud_cost_usd: number
}

export interface ComparisonReport {
  report_version: 'web-comparison-v1'
  status: 'PASS'
  run_id: string
  completed_at: string
  dataset_version: string
  dataset_sha256: string
  price_source: string
  arms: Record<'waf' | 'threshold' | 'llm', {
    metrics: ComparisonMetrics
    shadow_findings?: {
      harmful_marked: string[]; harmful_missed: string[]; normal_marked: string[]
      fixed_rate_limit_proposals: string[]; review_rate_limit_proposals: string[]
      model_input_tokens: number; model_output_tokens: number
    }
  }>
}

export async function listWebReviews(offset = 0) {
  const { data } = await apiClient.get<{ items: WebReview[]; total: number }>('/analysis/requests', {
    params: { contract_version: 'decision-v2', limit: 20, offset },
  })
  return data
}

export async function getWebReview(analysisId: string) {
  const { data } = await apiClient.get<WebReview>(`/analysis/requests/${encodeURIComponent(analysisId)}`)
  return data
}

export async function getComparisonReport(file = 'web-comparison.json') {
  try {
    const { data } = await axios.get<ComparisonReport>(`/evidence/${encodeURIComponent(file)}`, { timeout: 10000 })
    if (data.report_version !== 'web-comparison-v1' || data.status !== 'PASS') {
      throw new Error('对照实验报告格式无效。')
    }
    return data
  } catch (error) {
    if (axios.isAxiosError(error) && error.response?.status === 404) return null
    throw error
  }
}
