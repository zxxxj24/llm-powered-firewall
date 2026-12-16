import { apiClient } from '@/api/client'

export type PolicyAction = 'block' | 'alert' | 'allow'
export type PolicyState =
  | 'proposed'
  | 'pending'
  | 'validated'
  | 'approved'
  | 'active'
  | 'expired'
  | 'revoked'
  | 'revoke_requested'
  | 'failed'

export interface PolicySelector {
  src_ip: string
  dst_ip?: string | null
  dst_port?: number | null
  protocol?: 'tcp' | 'udp' | 'any'
  direction?: 'wan_to_lan' | 'lan_to_wan' | 'both'
}

export interface Policy {
  policy_id: string
  name: string
  source: string
  action: PolicyAction
  state: PolicyState
  selector: Record<string, unknown>
  ttl_seconds: number
  priority: number
  enabled: boolean
  reason: string
  confidence: number | null
  created_by: string
  evidence_event_id: string | null
  dedupe_key: string | null
  last_error: string | null
  created_at: string
  updated_at: string
  expires_at: string | null
  revoked_at: string | null
}

export interface PolicyListResponse {
  items: Policy[]
  total: number
}

export interface CreatePolicyPayload {
  name: string
  action: 'block' | 'alert'
  ttl_seconds: number
  priority?: number
  reason: string
  selector: PolicySelector
}

export async function listPolicies(params: {
  state?: string
  source?: string
  limit?: number
  offset?: number
} = {}): Promise<PolicyListResponse> {
  const { data } = await apiClient.get<PolicyListResponse>('/policies', { params })
  return data
}

export async function createPolicy(payload: CreatePolicyPayload): Promise<Policy> {
  const { data } = await apiClient.post<Policy>('/policies', payload)
  return data
}

export async function revokePolicy(policyId: string): Promise<Policy> {
  const { data } = await apiClient.post<Policy>(`/policies/${policyId}/revoke`)
  return data
}

export async function getPolicyEvidence(policyId: string) {
  const path = `/policies/${policyId}`
  const [policy, audit] = await Promise.all([
    apiClient.get<Omit<Policy, 'state'> & { state: PolicyState | 'proposed' | 'validated' | 'approved' }>(path),
    apiClient.get<{ items: {
      enforcement_id: string; executor: string; target: string; state: string;
      applied_at: string | null; error_message: string | null
    }[] }>(`${path}/enforcements`),
  ])
  return { policy: policy.data, audit: audit.data.items }
}
