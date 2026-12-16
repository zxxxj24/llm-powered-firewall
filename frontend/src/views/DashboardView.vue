<template>
  <div class="dashboard page-stack" :aria-busy="trendBusy" v-loading="overviewBusy && !stats">
    <el-alert v-if="error" :title="error" type="warning" :closable="false" show-icon />

    <div class="kpi-grid">
      <article v-for="item in kpis" :key="item.key" class="kpi-card" :class="item.tone">
        <span class="kpi-icon" :class="item.tone">
          <SecurityIcon :name="item.icon" />
        </span>
        <div class="kpi-copy">
          <span class="kpi-label">{{ item.label }}</span>
          <strong class="kpi-value" :style="{ color: item.valueColor }">{{ formatNumber(item.value) }}</strong>
          <span class="kpi-note">{{ item.note }}</span>
        </div>
        <Sparkline class="kpi-sparkline" :values="item.series" :color="item.color" />
      </article>
    </div>

    <div class="analytics-grid">
      <section class="panel distribution-panel">
        <div class="panel-heading">
          <h3>威胁等级分布</h3>
          <router-link class="distribution-total" :to="{ path: '/events', query: { label: 'attack' } }">
            共计 {{ riskTotal }} 个威胁事件 <el-icon><ArrowRight /></el-icon>
          </router-link>
        </div>
        <div class="distribution-body">
          <CategoryDonut :segments="riskSegments" />
          <ul class="risk-legend">
            <li v-for="item in riskLegend" :key="item.key">
              <span class="risk-label"><i :style="{ background: item.color }" />{{ item.label }}</span>
              <strong>{{ item.count }}</strong>
              <span class="risk-percent">{{ item.percent.toFixed(1) }}%</span>
            </li>
          </ul>
        </div>
      </section>

      <ProtectionStatusPanel :engines="engines" :pending-ai="pendingAi" />
    </div>

    <el-alert v-if="trendError" :title="trendError" type="warning" :closable="false" show-icon />
    <div v-if="activity" class="trend-grid">
      <ThreatTrendChart title="攻击事件趋势" metric="attacks" tone="cool" :buckets="activity.buckets"
        :window="activity.window" :generated-at="activity.generated_at" compact>
        <template #actions>
          <el-radio-group :model-value="dashboardWindow" class="chart-window" aria-label="攻击趋势时间范围"
            @change="selectWindow">
            <el-radio-button value="24h">近24小时</el-radio-button>
            <el-radio-button value="7d">近7天</el-radio-button>
            <el-radio-button value="30d">近30天</el-radio-button>
          </el-radio-group>
        </template>
      </ThreatTrendChart>
      <ThreatTrendChart title="入口拒绝趋势" metric="waf_rejections" tone="warm" :buckets="activity.buckets"
        :window="activity.window" :generated-at="activity.generated_at" compact>
        <template #actions>
          <el-radio-group :model-value="dashboardWindow" class="chart-window" aria-label="入口拒绝趋势时间范围"
            @change="selectWindow">
            <el-radio-button value="24h">近24小时</el-radio-button>
            <el-radio-button value="7d">近7天</el-radio-button>
            <el-radio-button value="30d">近30天</el-radio-button>
          </el-radio-group>
        </template>
      </ThreatTrendChart>
    </div>
    <div v-else class="trend-grid" aria-hidden="true">
      <div class="panel trend-skeleton" />
      <div class="panel trend-skeleton" />
    </div>

    <section class="panel recent-panel">
      <div class="panel-heading">
        <h3>最近安全事件</h3>
        <router-link to="/events" class="panel-link">查看全部 <el-icon><ArrowRight /></el-icon></router-link>
      </div>
      <DashboardEventsTable :events="recentEvents" @open="eventId = $event" />
    </section>

    <EventInvestigationDrawer :event-id="eventId" @close="eventId = null" />
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { ArrowRight } from '@element-plus/icons-vue'
import { getApiErrorMessage } from '@/api/client'
import { getOverview, getThreatActivity } from '@/api/stats'
import { listEngines } from '@/api/detection'
import { listAnalysisRequests } from '@/api/analysis'
import { listPolicies } from '@/api/policies'
import type { WebReview } from '@/api/analysis'
import type { EngineStatus } from '@/api/detection-types'
import type { OverviewStats, ThreatActivity, ThreatWindow } from '@/api/types'
import { dashboardUpdatedAt, dashboardWindow } from '@/composables/dashboardState'
import CategoryDonut from '@/components/CategoryDonut.vue'
import ProtectionStatusPanel from '@/components/ProtectionStatusPanel.vue'
import SecurityIcon from '@/components/SecurityIcon.vue'
import Sparkline from '@/components/Sparkline.vue'
import type { SecurityIconName } from '@/components/securityIcon'
import DashboardEventsTable from './DashboardEventsTable.vue'
import EventInvestigationDrawer from './EventInvestigationDrawer.vue'
import ThreatTrendChart from './ThreatTrendChart.vue'

const stats = ref<OverviewStats | null>(null)
const activity = ref<ThreatActivity | null>(null)
const engines = ref<EngineStatus[]>([])
const queuedItems = ref<WebReview[]>([])
const pendingAi = ref(0)
const policyTotal = ref(0)
const overviewBusy = ref(false)
const trendBusy = ref(true)
const error = ref('')
const trendError = ref('')
const eventId = ref<string | null>(null)
let trendRevision = 0

type KpiTone = 'teal' | 'rose' | 'purple' | 'green'
type Kpi = {
  key: string
  label: string
  value: number
  note: string
  icon: SecurityIconName
  tone: KpiTone
  color: string
  valueColor: string
  series: number[]
}

const severityCounts = computed(() => stats.value?.by_severity ?? {})
const riskTotals = computed(() => ({
  severe: (severityCounts.value['9'] ?? 0) + (severityCounts.value['10'] ?? 0),
  high: (severityCounts.value['7'] ?? 0) + (severityCounts.value['8'] ?? 0),
  medium: (severityCounts.value['5'] ?? 0) + (severityCounts.value['6'] ?? 0),
  low: ['1', '2', '3', '4'].reduce((sum, level) => sum + (severityCounts.value[level] ?? 0), 0),
}))
const riskSegments = computed(() => [
  { key: 'severe', label: '严重', count: riskTotals.value.severe, color: '#ff5a63' },
  { key: 'high', label: '高危', count: riskTotals.value.high, color: '#ff9c3f' },
  { key: 'medium', label: '中危', count: riskTotals.value.medium, color: '#ffd166' },
  { key: 'low', label: '低危', count: riskTotals.value.low, color: '#2dc39a' },
])
const riskTotal = computed(() => riskSegments.value.reduce((sum, item) => sum + item.count, 0))
const riskLegend = computed(() => riskSegments.value.map(item => ({
  ...item,
  percent: riskTotal.value ? (item.count / riskTotal.value) * 100 : 0,
})))

const recentEvents = computed(() => stats.value?.recent_events.slice(0, 2) ?? [])
const buckets = computed(() => activity.value?.buckets ?? [])
const detectionSeries = computed(() => buckets.value.map(bucket =>
  bucket.attacks + bucket.behavioral_alerts + bucket.waf_rejections))
const highSeries = computed(() => buckets.value.map(bucket => bucket.attacks))
const defenseSeries = computed(() => buckets.value.map(bucket => bucket.waf_rejections))
const pendingSeries = computed(() => {
  const times = queuedItems.value
    .map(item => Date.parse(item.created_at))
    .filter(Number.isFinite)
    .sort((left, right) => left - right)
  if (!times.length) return []
  const first = times[0]
  const last = times[times.length - 1]
  const bins = Array.from({ length: 12 }, () => 0)
  for (const time of times) {
    const index = last === first ? 0 : Math.min(11, Math.floor(((time - first) / (last - first)) * 12))
    bins[index] += 1
  }
  return bins
})

const kpis = computed<Kpi[]>(() => [
  {
    key: 'events', label: '检测事件', value: stats.value?.total_events ?? 0, note: '数据库累计',
    icon: 'shield-chart', tone: 'teal', color: '#18b8aa', valueColor: '#183451', series: detectionSeries.value,
  },
  {
    key: 'high', label: '高危威胁', value: riskTotals.value.severe, note: '严重度 ≥ 9',
    icon: 'warning', tone: 'rose', color: '#ff6b70', valueColor: '#ef5360', series: highSeries.value,
  },
  {
    key: 'ai', label: '待 AI 研判', value: pendingAi.value, note: '等待模型研判',
    icon: 'brain', tone: 'purple', color: '#8b6ce8', valueColor: '#183451', series: pendingSeries.value,
  },
  {
    key: 'defense', label: '防御执行', value: policyTotal.value, note: '策略执行记录',
    icon: 'shield-check', tone: 'green', color: '#22bd8d', valueColor: '#183451', series: defenseSeries.value,
  },
])

const numberFormat = new Intl.NumberFormat('zh-CN')
function formatNumber(value: number) { return numberFormat.format(value) }

async function loadOverview() {
  overviewBusy.value = true
  error.value = ''
  const [summary, engineResult, queueResult, policyResult] = await Promise.allSettled([
    getOverview(),
    listEngines(),
    listAnalysisRequests({ status: 'queued', limit: 100 }),
    listPolicies({ limit: 100 }),
  ])
  if (summary.status === 'fulfilled') {
    stats.value = summary.value
    dashboardUpdatedAt.value = summary.value.generated_at
  } else {
    error.value = getApiErrorMessage(summary.reason)
  }
  if (engineResult.status === 'fulfilled') engines.value = engineResult.value
  if (queueResult.status === 'fulfilled') {
    pendingAi.value = queueResult.value.total
    queuedItems.value = queueResult.value.items
  }
  if (policyResult.status === 'fulfilled') policyTotal.value = policyResult.value.total
  overviewBusy.value = false
}

async function loadActivity() {
  const revision = ++trendRevision
  trendBusy.value = true
  trendError.value = ''
  try {
    const data = await getThreatActivity(dashboardWindow.value)
    if (revision !== trendRevision) return
    activity.value = data
    dashboardUpdatedAt.value = data.generated_at
  } catch (cause) {
    if (revision !== trendRevision) return
    trendError.value = getApiErrorMessage(cause)
  } finally {
    if (revision === trendRevision) trendBusy.value = false
  }
}

function selectWindow(value: string | number | boolean | undefined) {
  if (typeof value !== 'string' || !['24h', '7d', '30d'].includes(value)) return
  const next = value as ThreatWindow
  if (next !== dashboardWindow.value) dashboardWindow.value = next
}

watch(dashboardWindow, () => {
  activity.value = null
  void loadActivity()
})

onMounted(() => {
  void loadOverview()
  void loadActivity()
})
</script>

<style scoped>
.dashboard { gap: 18px; }
.kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 18px; }
.kpi-card { position: relative; display: flex; align-items: center; gap: 15px; min-width: 0; min-height: 134px; padding: 22px;
  overflow: hidden; background: #fff; border: 1px solid #edf1f8; border-radius: 16px;
  box-shadow: 0 10px 28px rgba(31, 69, 111, .055); }
.kpi-card::after { position: absolute; right: -26px; bottom: -38px; width: 112px; height: 112px; content: '';
  border-radius: 50%; background: radial-gradient(circle, rgba(132, 210, 214, .1), transparent 68%); pointer-events: none; }
.kpi-icon { display: grid; flex: 0 0 auto; width: 54px; height: 54px; place-items: center; border-radius: 17px; font-size: 26px; }
.kpi-icon.teal { color: #0d9e94; background: linear-gradient(145deg, #e2fbf5, #d3f5f0); }
.kpi-icon.rose { color: #f15461; background: linear-gradient(145deg, #fff0f1, #ffe4e6); }
.kpi-icon.purple { color: #7f63df; background: linear-gradient(145deg, #f1ecff, #e9e1ff); }
.kpi-icon.green { color: #22b588; background: linear-gradient(145deg, #e8fbf3, #def8ed); }
.kpi-copy { display: flex; min-width: 0; flex-direction: column; gap: 4px; }
.kpi-label { color: #71849a; font-size: 13.5px; font-weight: 600; white-space: nowrap; }
.kpi-value { font-size: 34px; font-weight: 800; line-height: 1.08; letter-spacing: -.045em; font-variant-numeric: tabular-nums; }
.kpi-note { color: #9aabba; font-size: 10.5px; white-space: nowrap; }
.kpi-sparkline { flex: 0 0 120px; width: 120px; height: 44px; margin-left: auto; align-self: flex-end; opacity: .95; }
.analytics-grid { display: grid; grid-template-columns: minmax(0, .94fr) minmax(0, 1.06fr); gap: 18px; }
.distribution-panel { min-width: 0; padding: 20px; }
.distribution-total { display: inline-flex; align-items: center; gap: 5px; color: var(--primary); font-size: 11px; white-space: nowrap; }
.distribution-body { display: grid; grid-template-columns: minmax(0, 1fr) minmax(160px, .76fr); align-items: center; gap: 18px; min-height: 212px; }
.risk-legend { display: grid; gap: 20px; margin: 0; padding: 0 2px 0 0; list-style: none; }
.risk-legend li { display: grid; grid-template-columns: minmax(0, 1fr) auto 58px; align-items: center; gap: 10px; }
.risk-label { display: inline-flex; align-items: center; gap: 10px; color: #75879c; font-size: 12px; }
.risk-label i { width: 9px; height: 9px; flex: 0 0 auto; border-radius: 50%; }
.risk-legend strong { color: #334a63; font-size: 14px; font-variant-numeric: tabular-nums; }
.risk-percent { color: #8b9bad; font-size: 11px; text-align: right; font-variant-numeric: tabular-nums; }
.trend-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 18px; }
.trend-skeleton { min-height: 300px; background: linear-gradient(110deg, #fff 28%, #f6f9fd 38%, #fff 49%); background-size: 300% 100%;
  animation: shimmer 1.6s infinite; }
@keyframes shimmer { to { background-position: -100% 0; } }
.recent-panel { min-width: 0; padding: 12px 22px 8px; }
.recent-panel .panel-heading { align-items: center; margin-bottom: 4px; }
.recent-panel .panel-link { display: inline-flex; align-items: center; gap: 4px; }
@media (max-width: 1500px) {
  .kpi-sparkline { display: none; }
}
@media (max-width: 1380px) {
  .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 1100px) {
  .analytics-grid, .trend-grid { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 760px) {
  .kpi-grid { grid-template-columns: minmax(0, 1fr); gap: 12px; }
  .kpi-card { min-height: 116px; padding: 17px; }
  .distribution-panel, .recent-panel { padding: 15px; }
  .distribution-panel .panel-heading { flex-wrap: wrap; align-items: flex-start; gap: 6px; }
  .distribution-total { white-space: normal; }
  .distribution-body { grid-template-columns: minmax(0, 1fr); gap: 8px; }
  .distribution-body > :first-child { width: min(100%, 250px); margin-inline: auto; }
  .risk-legend { width: min(100%, 300px); margin: 0 auto 8px; gap: 13px; }
  .kpi-sparkline { flex-basis: 90px; width: 90px; }
}
</style>
