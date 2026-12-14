<template>
  <div class="dashboard page-stack">
    <div class="panel dashboard-toolbar">
      <div class="toolbar-heading">
        <h2>监测概览</h2>
        <a class="recent-link" href="#recent-events" @click.prevent="showRecent">最近事件 <el-icon><ArrowDown /></el-icon></a>
      </div>
      <div class="toolbar-controls">
        <el-radio-group :model-value="timeWindow" aria-label="统计时间范围" @change="selectWindow($event as ThreatWindow)">
          <el-radio-button value="24h">24 小时</el-radio-button>
          <el-radio-button value="7d">7 天</el-radio-button>
          <el-radio-button value="30d">30 天</el-radio-button>
        </el-radio-group>
        <el-button :icon="Refresh" :loading="busy || trendBusy" circle title="刷新数据" aria-label="刷新数据" @click="refresh" />
      </div>
    </div>

    <el-alert v-if="error" :title="error" type="warning" :closable="false" show-icon />
    <div class="metrics-grid" v-loading="(busy || trendBusy) && !activity">
      <article v-for="group in groups" :key="group.label" class="panel metric-group" :aria-label="group.label">
        <div v-for="item in group.items" :key="item.label" class="metric">
          <span class="metric-label" :title="item.hint">{{ item.label }} <el-icon :class="'metric-icon ' + item.tone"><component :is="item.icon" /></el-icon></span>
          <strong class="metric-value" :class="{ 'metric-text': typeof item.value === 'string' }">{{ item.value }}</strong>
        </div>
      </article>
    </div>

    <ThreatActivityPanel :activity="activity" :busy="trendBusy" :error="trendError" />

    <section id="recent-events" ref="recentSection" class="panel" tabindex="-1">
      <div class="panel-heading">
        <div><h3>最近事件</h3><p>按发生时间倒序 · 点击任意事件查看处置与流量证据</p></div>
        <router-link to="/events" class="panel-link">查看全部事件 →</router-link>
      </div>
      <EventTriageTable :events="stats?.recent_events || []" @open="eventId = $event" />
    </section>

    <section v-if="stats" class="panel">
      <div class="panel-heading"><div><h3>严重程度分布</h3><p>全部事件 · 严重度 0–10</p></div></div>
      <div class="severity-bands">
        <div v-for="level in severity" :key="level.score" :title="'严重度 ' + level.score + ' · ' + level.count + ' 条'">
          <strong>{{ level.count }}</strong>
          <span class="severity-pill" :class="severityClass(level.score)">{{ level.score }}</span>
        </div>
      </div>
    </section>
    <p v-if="stats" class="data-footnote">最近刷新 {{ formatTime(stats.generated_at) }}</p>
    <EventInvestigationDrawer :event-id="eventId" @close="eventId = null" />
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import type { Component } from 'vue'
import { ArrowDown, Bell, Connection, DataLine, Lock, Odometer, Refresh, Warning, WarningFilled } from '@element-plus/icons-vue'
import { getApiErrorMessage } from '@/api/client'
import { getHealth, getReady } from '@/api/health'
import { getOverview, getThreatActivity } from '@/api/stats'
import type { HealthResponse, OverviewStats, ReadyResponse, ThreatActivity, ThreatWindow } from '@/api/types'
import EventInvestigationDrawer from './EventInvestigationDrawer.vue'
import EventTriageTable from './EventTriageTable.vue'
import ThreatActivityPanel from './ThreatActivityPanel.vue'
import { formatTime, severityClass } from './eventPresentation'

const stats = ref<OverviewStats | null>(null)
const health = ref<HealthResponse | null>(null)
const ready = ref<ReadyResponse | null>(null)
const activity = ref<ThreatActivity | null>(null)
const timeWindow = ref<ThreatWindow>('24h')
const busy = ref(false)
const trendBusy = ref(false)
const error = ref('')
const trendError = ref('')
const eventId = ref<string | null>(null)
const recentSection = ref<HTMLElement | null>(null)
let trendRevision = 0

type Metric = { label: string; value: number | string; icon: Component; tone: 'teal' | 'orange' | 'rose'; hint?: string }
const groups = computed<{ label: string; items: Metric[] }[]>(() => [
  { label: '事件统计', items: [
    { label: '入库事件', value: activity.value?.total_events ?? '—', icon: DataLine, tone: 'teal' },
    { label: '攻击事件', value: sum('attacks'), icon: Warning, tone: 'orange' },
    { label: '行为告警', value: sum('behavioral_alerts'), icon: Bell, tone: 'teal' },
  ] },
  { label: '处置与风险', items: [
    { label: '入口拒绝', value: sum('waf_rejections'), icon: Lock, tone: 'teal' },
    { label: '高危攻击', hint: '严重度 ≥ 8 的攻击事件', value: activity.value?.high_severity_attacks ?? '—', icon: WarningFilled, tone: 'rose' },
  ] },
  { label: '平台状态', items: [
    { label: '后端 API', value: health.value?.status === 'ok' ? '运行中' : busy.value ? '检查中' : '不可用',
      icon: Odometer, tone: health.value?.status === 'ok' ? 'teal' : 'rose' },
    { label: '数据库', value: ready.value?.status === 'ready' ? '已连接' : busy.value ? '检查中' : '不可用',
      icon: Connection, tone: ready.value?.status === 'ready' ? 'teal' : 'rose' },
  ] },
])

function sum(metric: 'attacks' | 'behavioral_alerts' | 'waf_rejections') {
  return activity.value?.buckets.reduce((total, row) => total + row[metric], 0) ?? '—'
}

const severity = computed(() => Array.from({ length: 11 }, (_, score) =>
  ({ score, count: stats.value?.by_severity[String(score)] || 0 })))

async function loadOverview() {
  busy.value = true
  error.value = ''
  const [status, database, summary] = await Promise.allSettled([getHealth(), getReady(), getOverview()])
  health.value = status.status === 'fulfilled' ? status.value : null
  ready.value = database.status === 'fulfilled' ? database.value : null
  if (summary.status === 'fulfilled') stats.value = summary.value
  else error.value = getApiErrorMessage(summary.reason)
  busy.value = false
}

async function loadActivity() {
  const revision = ++trendRevision
  trendBusy.value = true
  trendError.value = ''
  try {
    const data = await getThreatActivity(timeWindow.value)
    if (revision === trendRevision) activity.value = data
  } catch (cause) {
    if (revision === trendRevision) trendError.value = getApiErrorMessage(cause)
  } finally {
    if (revision === trendRevision) trendBusy.value = false
  }
}

function selectWindow(value: ThreatWindow) {
  if (value === timeWindow.value) return
  timeWindow.value = value
  activity.value = null
  void loadActivity()
}

function showRecent() {
  recentSection.value?.focus({ preventScroll: true })
  recentSection.value?.scrollIntoView({ block: 'start' })
}

async function refresh() {
  await Promise.all([loadOverview(), loadActivity()])
}

onMounted(refresh)
</script>

<style scoped>
.dashboard { gap: 17px; }
.dashboard-toolbar { padding: 10px 14px; min-height: 54px; justify-content: space-between; }
.dashboard-toolbar, .toolbar-heading, .toolbar-controls { display: flex; flex-wrap: wrap; align-items: center; gap: 9px 16px; }
.toolbar-heading h2 { margin: 0; font-size: 14px; }
.recent-link { display: inline-flex; align-items: center; gap: 4px; color: var(--muted); font-size: 12px; }
.recent-link:hover { color: var(--primary); }
.toolbar-controls { gap: 9px; }
.dashboard-toolbar :deep(.el-radio-group) { padding: 3px; border-radius: 8px; background: var(--content-bg); }
.dashboard-toolbar :deep(.el-radio-button__inner) { border: 0; border-radius: 6px; padding: 7px 13px; background: transparent; box-shadow: none; font-size: 12px; }
.dashboard-toolbar :deep(.el-radio-button.is-active .el-radio-button__inner) { background: var(--primary); color: #fff; }
.metrics-grid { display: grid; grid-template-columns: 1.25fr 1fr 1fr; gap: 17px; }
.metric-group { display: flex; min-width: 0; padding: 15px 0; }
.metric { display: grid; flex: 1; align-content: center; gap: 9px; min-width: 0; padding: 2px clamp(9px, 1.25vw, 21px); }
.metric + .metric { border-left: 1px solid var(--border); }
.metric-label { display: flex; align-items: center; flex-wrap: wrap; gap: 5px 7px; color: var(--muted); font-size: 12px; }
.metric-value { font-size: 28px; line-height: 1; letter-spacing: -.04em; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.metric-value.metric-text { font-size: 18px; letter-spacing: 0; }
.metric-icon { width: 19px; height: 19px; border-radius: 50%; flex: 0 0 auto; font-size: 12px; }
.metric-icon.teal { color: #007d7c; background: #e4f7f5; }
.metric-icon.orange { color: #9e5408; background: #fff1df; }
.metric-icon.rose { color: #b72f4a; background: #fdeaf0; }
#recent-events:focus { outline: none; }
.severity-bands { display: grid; grid-template-columns: repeat(11, minmax(34px, 1fr)); gap: 6px; overflow-x: auto; }
.severity-bands div { display: grid; justify-items: center; gap: 5px; font-variant-numeric: tabular-nums; }
@media (max-width: 1000px) {
  .metrics-grid { grid-template-columns: 1fr 1fr; }
  .metric-group:first-child { grid-column: 1 / -1; }
}
@media (max-width: 640px) {
  .dashboard, .metrics-grid { gap: 10px; }
  .metric-group { padding: 10px 0; }
  .metric { gap: 7px; padding: 2px 7px; }
  .metric-label { font-size: 11px; }
  .metric-value { font-size: 21px; }
  .metric-value.metric-text { font-size: 14px; }
  .dashboard > .panel:not(.metric-group) { padding: 12px; }
  .dashboard-toolbar :deep(.el-radio-button__inner) { padding-inline: 7px; }
}
@media (max-width: 420px) { .metrics-grid { grid-template-columns: 1fr; } }
</style>
