import axios from 'axios'
import { apiClient } from './client'

export interface WebReview {
  analysis_id: string
  event_id: string
  status: string
  event_confidence: number | null
  request_payload: {
    schema_version: string
    window_seconds: number
    observed_count: number
    not_found_count: number
    distinct_not_found_paths: number
    success_count: number
    waf_coverage: string
    truncated: boolean
  } | null
  response: { action: string; reason: string; feature_refs: string[] } | null
  model: string | null
  decision_action: string | null
  failure_reason: string | null
  created_at: string
  started_at: string | null
  summary_at: string | null
  summary_hash: string | null
  decided_at: string | null
  anchor_request_id: string | null
  control_id: string | null
  control_state: string | null
  actual_action: 'rate_limit' | 'unchanged' | null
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
  arms: Record<'waf' | 'threshold' | 'llm', { metrics: ComparisonMetrics }>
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

export async function getComparisonReport() {
  try {
    const { data } = await axios.get<ComparisonReport>('/evidence/web-comparison.json', { timeout: 10000 })
    if (data.report_version !== 'web-comparison-v1' || data.status !== 'PASS') {
      throw new Error('对照实验报告格式无效。')
    }
    return data
  } catch (error) {
    if (axios.isAxiosError(error) && error.response?.status === 404) return null
    throw error
  }
}
