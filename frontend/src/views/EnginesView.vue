<template>
  <div class="engines-page page-stack" v-loading="loading">
    <div class="section-heading">
      <div>
        <h2>检测引擎</h2>
        <p>Suricata、Zeek、Coraza 独立运行；状态和版本来自引擎健康接口，不使用前端模拟值。</p>
      </div>
      <el-button :icon="Refresh" :loading="refreshing" @click="refresh">刷新</el-button>
    </div>

    <el-alert v-if="error" :title="error" type="error" show-icon :closable="false" class="inline-alert" />

    <div class="engine-grid">
      <article v-for="engine in engines" :key="engine.engine" class="panel engine-card">
        <div class="engine-card-head">
          <div class="engine-symbol" :class="`engine-${engine.engine}`">
            {{ engineLabel(engine.engine).slice(0, 2) }}
          </div>
          <div class="engine-title">
            <h3>{{ engineLabel(engine.engine) }}</h3>
            <p>{{ enginePurpose(engine.engine) }}</p>
          </div>
          <el-tag :type="statusType(engine.status)" effect="dark" size="small">
            {{ statusText(engine.status) }}
          </el-tag>
        </div>
        <dl class="engine-meta">
          <div><dt>版本</dt><dd>{{ engine.version || '—' }}</dd></div>
          <div>
            <dt>规则/脚本</dt>
            <dd>{{ engine.rules_loaded === true ? '已加载' : engine.rules_loaded === false ? '未加载' : '未验证' }}</dd>
          </div>
          <div><dt>检查时间</dt><dd>{{ formatTime(engine.checked_at) }}</dd></div>
        </dl>
        <p v-if="engine.detail" class="engine-detail">{{ engine.detail }}</p>
        <div class="engine-foot">
          <span>事件 {{ stats?.by_source?.[engine.engine] ?? 0 }} 条</span>
          <router-link :to="{ path: '/tasks', query: { engine: engine.engine } }">创建任务 →</router-link>
        </div>
      </article>
    </div>

    <div class="mini-stats">
      <article class="mini-stat">
        <span>统一事件</span>
        <strong>{{ stats?.total_events ?? '—' }}</strong>
      </article>
      <article class="mini-stat">
        <span>攻击事件</span>
        <strong class="text-danger">{{ stats?.attack_events ?? '—' }}</strong>
      </article>
      <article class="mini-stat">
        <span>检测任务</span>
        <strong>{{ taskTotal }}</strong>
      </article>
      <article class="mini-stat">
        <span>运行中</span>
        <strong>{{ runningCount }}</strong>
      </article>
    </div>

    <section class="panel">
      <div class="panel-heading">
        <div>
          <h3>最近检测任务</h3>
          <p>任务状态与结构化结果均来自 PostgreSQL</p>
        </div>
        <router-link to="/tasks" class="panel-link">全部任务 →</router-link>
      </div>
      <el-table :data="tasks" empty-text="暂无检测任务" row-key="task_id" @row-click="openTask">
        <el-table-column prop="task_id" label="任务 ID" min-width="210">
          <template #default="{ row }"><span class="mono">{{ shortId(row.task_id) }}</span></template>
        </el-table-column>
        <el-table-column prop="engine" label="引擎" width="105">
          <template #default="{ row }">{{ engineLabel(row.engine) }}</template>
        </el-table-column>
        <el-table-column prop="input_reference" label="输入" min-width="190" show-overflow-tooltip />
        <el-table-column prop="status" label="状态" width="100">
          <template #default="{ row }">
            <el-tag :type="taskStatusType(row.status)" size="small">{{ taskStatusText(row.status) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="alert_count" label="告警" width="80" align="center" />
        <el-table-column prop="parsed_event_count" label="事件" width="80" align="center" />
        <el-table-column prop="created_at" label="创建时间" width="170">
          <template #default="{ row }">{{ formatTime(row.created_at) }}</template>
        </el-table-column>
      </el-table>
    </section>

    <p class="data-footnote">最后检查：{{ lastChecked ? formatTime(lastChecked.toISOString()) : '—' }} · 每 15 秒自动刷新</p>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { Refresh } from '@element-plus/icons-vue'

import { getApiErrorMessage } from '@/api/client'
import { listDetectionTasks, listEngines } from '@/api/detection'
import { getOverview } from '@/api/stats'
import type {
  DetectionEngine,
  DetectionTask,
  DetectionTaskStatus,
  EngineStatus,
} from '@/api/detection-types'
import type { OverviewStats } from '@/api/types'

const router = useRouter()
const engines = ref<EngineStatus[]>([])
const tasks = ref<DetectionTask[]>([])
const taskTotal = ref(0)
const stats = ref<OverviewStats | null>(null)
const loading = ref(true)
const refreshing = ref(false)
const error = ref('')
const lastChecked = ref<Date | null>(null)
let timer: number | undefined

const runningCount = computed(
  () => tasks.value.filter((task) => task.status === 'pending' || task.status === 'running').length,
)

function engineLabel(engine: DetectionEngine): string {
  return { suricata: 'Suricata', zeek: 'Zeek', coraza: 'Coraza' }[engine]
}

function enginePurpose(engine: DetectionEngine): string {
  return {
    suricata: '网络签名与规则检测',
    zeek: '连接、DNS、TLS 行为上下文',
    coraza: 'HTTP 请求 CRS 规则检测',
  }[engine]
}

function statusType(status: EngineStatus['status']): 'success' | 'danger' | 'warning' {
  if (status === 'up') return 'success'
  if (status === 'degraded') return 'warning'
  return 'danger'
}

function statusText(status: EngineStatus['status']): string {
  return { up: '运行中', down: '不可用', degraded: '降级' }[status]
}

function taskStatusType(status: DetectionTaskStatus): 'success' | 'danger' | 'warning' | 'info' {
  if (status === 'succeeded') return 'success'
  if (status === 'failed') return 'danger'
  if (status === 'running') return 'warning'
  return 'info'
}

function taskStatusText(status: DetectionTaskStatus): string {
  return { pending: '等待中', running: '运行中', succeeded: '成功', failed: '失败' }[status]
}

function shortId(value: string): string {
  return value.length > 18 ? `${value.slice(0, 8)}…${value.slice(-6)}` : value
}

function formatTime(value: string | null | undefined): string {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString('zh-CN', { hour12: false })
}

async function load(): Promise<void> {
  error.value = ''
  const results = await Promise.allSettled([
    listEngines(),
    listDetectionTasks({ limit: 8 }),
    getOverview(),
  ])
  const [engineResult, taskResult, statsResult] = results
  if (engineResult.status === 'fulfilled') engines.value = engineResult.value
  if (taskResult.status === 'fulfilled') {
    tasks.value = taskResult.value.items
    taskTotal.value = taskResult.value.total
  }
  if (statsResult.status === 'fulfilled') stats.value = statsResult.value
  const messages = results
    .filter((result): result is PromiseRejectedResult => result.status === 'rejected')
    .map((result) => getApiErrorMessage(result.reason))
  error.value = messages.join('；')
  if (results.some((result) => result.status === 'fulfilled')) lastChecked.value = new Date()
}

async function refresh(): Promise<void> {
  refreshing.value = true
  try {
    await load()
  } finally {
    refreshing.value = false
  }
}

function openTask(row: DetectionTask): void {
  void router.push({ path: '/tasks', query: { task: row.task_id } })
}

onMounted(async () => {
  await load()
  loading.value = false
  timer = window.setInterval(() => void load(), 15000)
})

onBeforeUnmount(() => {
  if (timer) window.clearInterval(timer)
})
</script>

<style scoped>
.engine-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 18px;
}
.engine-card {
  padding: 20px;
}
.engine-card-head {
  display: flex;
  align-items: flex-start;
  gap: 12px;
}
.engine-symbol {
  width: 40px;
  height: 40px;
  border-radius: 10px;
  display: grid;
  place-items: center;
  color: #fff;
  font-weight: 700;
  font-size: 13px;
  flex: 0 0 auto;
}
.engine-suricata { background: #dc2626; }
.engine-zeek { background: #2563eb; }
.engine-coraza { background: #7c3aed; }
.engine-title { flex: 1; min-width: 0; }
.engine-title h3 { margin: 0 0 4px; font-size: 16px; color: #0f172a; }
.engine-title p { margin: 0; color: #64748b; font-size: 12px; }
.engine-meta {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
  margin: 18px 0 0;
  padding-top: 14px;
  border-top: 1px solid #eef2f7;
}
.engine-meta dt { color: #94a3b8; font-size: 12px; margin-bottom: 4px; }
.engine-meta dd { margin: 0; color: #1e293b; font-size: 13px; font-weight: 600; }
.engine-detail { margin: 12px 0 0; color: #b45309; font-size: 12px; word-break: break-word; }
.engine-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-top: 16px;
  color: #64748b;
  font-size: 12px;
}
.engine-foot a { color: #2563eb; text-decoration: none; font-weight: 600; }
.mini-stats {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 14px;
}
.mini-stat {
  padding: 16px 18px;
  background: #fff;
  border: 1px solid #e8edf5;
  border-radius: 12px;
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.mini-stat span { color: #64748b; font-size: 13px; }
.mini-stat strong { color: #0f172a; font-size: 22px; }
@media (max-width: 1100px) {
  .engine-grid { grid-template-columns: 1fr; }
  .mini-stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
</style>
