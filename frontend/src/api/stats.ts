import { apiClient } from '@/api/client'
import type { OverviewStats } from '@/api/types'

export async function getOverview(): Promise<OverviewStats> {
  const { data } = await apiClient.get<OverviewStats>('/stats/overview')
  return data
}
