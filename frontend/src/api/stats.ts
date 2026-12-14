import { apiClient } from '@/api/client'
import type { OverviewStats, ThreatActivity, ThreatWindow } from '@/api/types'

export async function getOverview(): Promise<OverviewStats> {
  const { data } = await apiClient.get<OverviewStats>('/stats/overview')
  return data
}

export async function getThreatActivity(window: ThreatWindow): Promise<ThreatActivity> {
  return (await apiClient.get<ThreatActivity>('/stats/threat-activity', { params: { window } })).data
}
