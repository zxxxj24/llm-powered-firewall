<template>
  <div class="dashboard page-stack" v-loading="loading">
    <div class="section-heading">
      <div>
        <h2>运行态势</h2>
        <p>数据来自后端 API 与 PostgreSQL 实时查询；空库时所有计数为 0。</p>
      </div>
      <el-button :icon="Refresh" :loading="refreshing" @click="refresh">刷新数据</el-button>
    </div>

    <el-alert
      v-if="error"
      :title="error"
      type="warning"
      show-icon
      :closable="false"
      class="inline-alert"
    />

    <el-alert
      v-if="stats && stats.total_events === 0"
      title="当前数据库为空：统计为 0，事件列表为空。请在检测任务页提交受控 PCAP 或明文 HTTP 检测任务。"
      type="info"
      show-icon
      :closable="false"
      class="inline-alert"
    />

    <div class="stats-grid">
      <article class="stat-card">
        <div class="stat-top">
          <span class="stat-label">后端 API</span>
          <el-icon class="stat-icon"><Odometer /></el-icon>
        </div>
        <div class="stat-value-row">
          <span class="stat-value" :class="apiOnline ? 'text-success' : healthError ? 'text-danger' : 'text-muted'">
            {{ health ? (apiOnline ? '运行中' : '异常') : healthError ? '不可用' : '检查中' }}
          </span>
          <span class="status-dot" :class="apiOnline ? 'is-online' : healthError ? 'is-offline' : ''" />
        </div>
        <p class="stat-hint">
          {{ health ? `${health.service} · v${health.version}` : '等待 /api/v1/health 响应' }}
        </p>
      </article>

      <article class="stat-card">
        <div class="stat-top">
          <span class="stat-label">数据库</span>
          <el-icon class="stat-icon"><Connection /></el-icon>
        </div>
        <div class="stat-value-row">
          <span class="stat-value" :class="dbOnline ? 'text-success' : readyError ? 'text-danger' : 'text-muted'">
            {{ ready ? (dbOnline ? '已连接' : '未连接') : readyError ? '不可用' : '检查中' }}
          </span>
          <el-icon v-if="ready || readyError" class="stat-state-icon" :class="dbOnline ? 'text-success' : 'text-danger'">
            <component :is="dbOnline ? CircleCheck : CircleClose" />
          </el-icon>
        </div>
        <p class="stat-hint">
          {{ ready?.detail || (readyError ? '数据库连接检查失败' : 'PostgreSQL readiness · /api/v1/ready') }}
        </p>
      </article>

      <article class="stat-card">
        <div class="stat-top">
          <span class="stat-label">安全事件总数</span>
          <el-icon class="stat-icon"><DataLine /></el-icon>
        </div>
        <div class="stat-value-row">
          <span class="stat-value">{{ stats ? stats.total_events : '—' }}</span>
        </div>
        <p class="stat-hint">security_events 表实时计数</p>
      </article>

      <article class="stat-card stat-card-attack">
        <div class="stat-top">
          <span class="stat-label">攻击事件</span>
          <el-icon class="stat-icon"><Warning /></el-icon>
        </div>
        <div class="stat-value-row">
          <span class="stat-value text-danger">{{ stats ? stats.attack_events : '—' }}</span>
          <el-tag v-if="stats && stats.attack_events > 0" type="danger" effect="dark" size="small">
            需关注
          </el-tag>
        </div>
        <p class="stat-hint">label = attack</p>
      </article>
    </div>

    <div class="dashboard-grid">
      <section class="panel composition-panel">
        <div class="panel-heading">
          <div>
            <h3>事件构成</h3>
            <p>normal / attack / unknown</p>
          </div>
        </div>
        <div class="composition-body">
          <div class="donut-wrap">
            <div class="donut" :style="donutStyle">
              <div class="donut-hole">
                <strong>{{ stats ? stats.total_events : '—' }}</strong>
                <span>总事件</span>
              </div>
            </div>
          </div>
          <ul class="legend">
            <li v-for="item in composition" :key="item.label">
              <span class="legend-dot" :style="{ background: item.color }" />
              <span class="legend-label">{{ item.label }}</span>
              <strong>{{ item.value }}</strong>
            </li>
          </ul>
        </div>
        <p v-if="stats && stats.total_events === 0" class="panel-empty-hint">
          空数据库：环形图为灰色占位。
        </p>
      </section>

      <section class="panel">
        <div class="panel-heading">
          <div>
            <h3>严重程度分布</h3>
            <p>0–10，按事件数量排序</p>
          </div>
          <span class="panel-meta">{{ severityTotal }} 条</span>
        </div>
        <div class="severity-list">
          <div v-for="row in severityRows" :key="row.level" class="severity-row">
            <span class="severity-level">{{ row.level }}</span>
            <div class="severity-track">
              <span
                class="severity-bar"
                :style="{ width: row.width, background: severityColor(row.level) }"
              />
            </div>
            <span class="severity-count">{{ row.count }}</span>
          </div>
        </div>
      </section>
    </div>

    <section class="panel">
      <div class="panel-heading">
        <div>
          <h3>最近事件</h3>
          <p>按发生时间倒序，最多 5 条</p>
        </div>
        <router-link to="/events" class="panel-link">查看全部 →</router-link>
      </div>
      <el-table :data="recentEvents" class="recent-table" empty-text="暂无安全事件">
        <el-table-column prop="event_id" label="事件 ID" min-width="190">
          <template #default="{ row }">
            <span class="mono">{{ row.event_id }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="event_time" label="发生时间" width="180">
          <template #default="{ row }">{{ formatTime(row.event_time) }}</template>
        </el-table-column>
        <el-table-column prop="source" label="来源" width="120" />
        <el-table-column prop="event_type" label="类型" width="130" />
        <el-table-column prop="severity" label="严重度" width="90" align="center">
          <template #default="{ row }">
            <span class="severity-pill" :class="severityClass(row.severity)">
              {{ row.severity }}
            </span>
          </template>
        </el-table-column>
        <el-table-column prop="label" label="标签" width="100" align="center">
          <template #default="{ row }">
            <el-tag :type="labelType(row.label)" effect="dark" size="small">
              {{ labelText(row.label) }}
            </el-tag>
          </template>
        </el-table-column>
        <template #empty>
          <el-empty description="暂无安全事件" :image-size="70" />
        </template>
      </el-table>
    </section>

    <p class="data-footnote">
      最后刷新：{{ lastUpdated ? formatTime(lastUpdated.toISOString()) : '—' }} ·
      本页不包含任何前端写死的统计或模拟事件。
    </p>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import {
  CircleCheck,
  CircleClose,
  Connection,
  DataLine,
  Odometer,
  Refresh,
  Warning,
} from '@element-plus/icons-vue'

import { getApiErrorMessage } from '@/api/client'
import { getHealth, getReady } from '@/api/health'
import { getOverview } from '@/api/stats'
import type { EventLabel, HealthResponse, OverviewStats, ReadyResponse } from '@/api/types'

const loading = ref(true)
const refreshing = ref(false)
const error = ref('')
const health = ref<HealthResponse | null>(null)
const ready = ref<ReadyResponse | null>(null)
const stats = ref<OverviewStats | null>(null)
const healthError = ref(false)
const readyError = ref(false)
const lastUpdated = ref<Date | null>(null)

const apiOnline = computed(() => health.value?.status === 'ok')
const dbOnline = computed(() => ready.value?.status === 'ready')

const composition = computed(() => [
  { label: '正常', value: stats.value?.normal_events ?? 0, color: '#22c55e' },
  { label: '攻击', value: stats.value?.attack_events ?? 0, color: '#ef4444' },
  { label: '未知', value: stats.value?.unknown_events ?? 0, color: '#94a3b8' },
])

const donutStyle = computed(() => {
  const total = stats.value?.total_events ?? 0
  if (!total) return { background: 'conic-gradient(#e2e8f0 0 100%)' }
  let cursor = 0
  const segments = composition.value.map((item) => {
    const start = cursor
    cursor += (item.value / total) * 100
    return `${item.color} ${start}% ${cursor}%`
  })
  return { background: `conic-gradient(${segments.join(', ')})` }
})

const severityTotal = computed(() => {
  if (!stats.value) return 0
  return Object.values(stats.value.by_severity).reduce((sum, value) => sum + value, 0)
})

const severityRows = computed(() => {
  const values = Array.from({ length: 11 }, (_, level) => ({
    level,
    count: Number(stats.value?.by_severity[String(level)] ?? 0),
  }))
  const max = Math.max(1, ...values.map((item) => item.count))
  return values.reverse().map((item) => ({
    ...item,
    width: `${Math.round((item.count / max) * 100)}%`,
  }))
})

const recentEvents = computed(() => stats.value?.recent_events ?? [])

function severityColor(level: number): string {
  if (level >= 8) return '#ef4444'
  if (level >= 6) return '#f97316'
  if (level >= 3) return '#eab308'
  if (level >= 1) return '#3b82f6'
  return '#cbd5e1'
}

function severityClass(level: number): string {
  if (level >= 8) return 'sev-critical'
  if (level >= 6) return 'sev-high'
  if (level >= 3) return 'sev-medium'
  return 'sev-low'
}

function labelType(label: EventLabel): 'danger' | 'success' | 'info' {
  if (label === 'attack') return 'danger'
  if (label === 'normal') return 'success'
  return 'info'
}

function labelText(label: EventLabel): string {
  if (label === 'attack') return '攻击'
  if (label === 'normal') return '正常'
  return '未知'
}

function formatTime(value: string | null | undefined): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString('zh-CN', { hour12: false })
}

async function load(): Promise<void> {
  error.value = ''
  const results = await Promise.allSettled([getHealth(), getReady(), getOverview()])
  const [healthResult, readyResult, statsResult] = results

  if (healthResult.status === 'fulfilled') health.value = healthResult.value
  if (readyResult.status === 'fulfilled') ready.value = readyResult.value
  if (statsResult.status === 'fulfilled') stats.value = statsResult.value
  healthError.value = healthResult.status === 'rejected'
  readyError.value = readyResult.status === 'rejected'
  if (healthError.value) health.value = null
  if (readyError.value) ready.value = null

  const messages: string[] = []
  if (healthResult.status === 'rejected') messages.push(`API 状态：${getApiErrorMessage(healthResult.reason)}`)
  if (readyResult.status === 'rejected') messages.push(`数据库状态：${getApiErrorMessage(readyResult.reason)}`)
  if (statsResult.status === 'rejected') messages.push(`统计数据：${getApiErrorMessage(statsResult.reason)}`)
  error.value = messages.join('；')

  if (results.some((result) => result.status === 'fulfilled')) {
    lastUpdated.value = new Date()
  }
}

async function refresh(): Promise<void> {
  refreshing.value = true
  try {
    await load()
  } finally {
    refreshing.value = false
  }
}

onMounted(async () => {
  try {
    await load()
  } finally {
    loading.value = false
  }
})
</script>
