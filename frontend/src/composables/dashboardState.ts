import { ref } from 'vue'
import type { ThreatWindow } from '@/api/types'

/**
 * Shared by the dashboard and its top-bar controls. Keeping the selected
 * window here lets the global header stay in sync with the charts without
 * duplicating state or triggering a second fetch.
 */
export const dashboardWindow = ref<ThreatWindow>('24h')
export const dashboardUpdatedAt = ref<string | null>(null)
