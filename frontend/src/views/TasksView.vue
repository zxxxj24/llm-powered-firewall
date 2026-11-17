<template>
  <div class="tasks-page page-stack" v-loading="loading">
    <div class="section-heading">
      <div>
        <h2>检测任务</h2>
        <p>离线 PCAP 交给 Suricata / Zeek；明文 HTTP 交给 Coraza + OWASP CRS。前端只展示真实任务与真实日志。</p>
      </div>
      <el-button :icon="Refresh" :loading="refreshing" @click="refresh">刷新</el-button>
    </div>

    <el-alert v-if="error" :title="error" type="error" show-icon :closable="false" class="inline-alert" />

    <section class="panel create-panel">
      <div class="panel-heading">
        <div>
          <h3>新建检测任务</h3>
          <p>PCAP 只能从受控样本目录选择；HTTP 请求只经过本地 Coraza 入口，不读取 PCAP 中的 TLS 密文。</p>
        </div>
      </div>

      <el-form label-position="top" class="task-form" @submit.prevent>
        <div class="form-grid">
          <el-form-item label="检测引擎">
            <el-select v-model="engine" class="full-width" @change="handleEngineChange">
              <el-option label="Suricata · 网络签名" value="suricata" />
              <el-option label="Zeek · 网络行为" value="zeek" />
              <el-option label="Coraza · HTTP CRS" value="coraza" />
            </el-select>
          </el-form-item>

          <el-form-item v-if="engine !== 'coraza'" label="PCAP 样本">
            <el-select v-model="sample" class="full-width" placeholder="选择测试 PCAP">
              <el-option
                v-for="item in samples"
                :key="item.name"
                :label="`${item.name}（${formatBytes(item.size)}）`"
                :value="item.name"
              />
            </el-select>
          </el-form-item>

          <el-form-item v-else label="HTTP 方法">
            <el-select v-model="method" class="full-width">
              <el-option label="GET" value="GET" />
              <el-option label="POST" value="POST" />
            </el-select>
          </el-form-item>

          <el-form-item v-if="engine === 'coraza'" label="请求路径">
            <el-input v-model="path" placeholder="/" @keyup.enter="submitTask" />
          </el-form-item>

          <el-form-item v-if="engine === 'coraza'" label="URL 参数（key=value&amp;...）">
            <el-input v-model="queryText" placeholder="id=1&amp;q=test" />
          </el-form-item>
        </div>

        <template v-if="engine === 'coraza'">
          <div class="form-grid form-grid-3">
            <el-form-item label="请求头（JSON 对象）">
              <el-input v-model="headersText" type="textarea" :rows="3" placeholder='{"X-Test":"phase2"}' />
            </el-form-item>
            <el-form-item label="Cookie（JSON 对象）">
              <el-input v-model="cookiesText" type="textarea" :rows="3" placeholder='{"session":"phase2"}' />
            </el-form-item>
            <el-form-item label="请求体格式">
              <el-select v-model="bodyKind" class="full-width">
                <el-option label="无请求体" value="none" />
                <el-option label="JSON" value="json" />
                <el-option label="表单" value="form" />
                <el-option label="原始文本" value="raw" />
              </el-select>
            </el-form-item>
          </div>
          <el-form-item v-if="bodyKind !== 'none'" label="请求体">
            <el-input
              v-model="bodyText"
              type="textarea"
              :rows="5"
              :placeholder="bodyPlaceholder"
            />
          </el-form-item>
        </template>

        <div class="form-actions">
          <el-button type="primary" :loading="submitting" :icon="CaretRight" @click="submitTask">
            创建并执行
          </el-button>
          <span class="form-hint">任务在后台执行，列表会自动刷新状态。</span>
        </div>
      </el-form>
    </section>

    <section class="panel">
      <div class="panel-heading">
        <div>
          <h3>任务记录</h3>
          <p>共 {{ taskTotal }} 个任务 · 原始日志保存在 data/raw 下</p>
        </div>
        <div class="task-filters">
          <el-select v-model="filterEngine" clearable placeholder="全部引擎" size="small" class="filter-select">
            <el-option label="Suricata" value="suricata" />
            <el-option label="Zeek" value="zeek" />
            <el-option label="Coraza" value="coraza" />
          </el-select>
          <el-select v-model="filterStatus" clearable placeholder="全部状态" size="small" class="filter-select">
            <el-option label="等待中" value="pending" />
            <el-option label="运行中" value="running" />
            <el-option label="成功" value="succeeded" />
            <el-option label="失败" value="failed" />
          </el-select>
          <el-button size="small" :icon="Search" @click="loadTasks">筛选</el-button>
        </div>
      </div>

      <el-table
        :data="tasks"
        row-key="task_id"
        empty-text="暂无检测任务"
        class="task-table"
        @row-click="openTask"
      >
        <el-table-column prop="task_id" label="任务 ID" min-width="210">
          <template #default="{ row }"><span class="mono">{{ shortId(row.task_id) }}</span></template>
        </el-table-column>
        <el-table-column prop="engine" label="引擎" width="105">
          <template #default="{ row }">{{ engineLabel(row.engine) }}</template>
        </el-table-column>
        <el-table-column prop="input_type" label="输入" width="80" />
        <el-table-column prop="input_reference" label="输入引用" min-width="190" show-overflow-tooltip />
        <el-table-column prop="status" label="状态" width="95">
          <template #default="{ row }">
            <el-tag :type="taskStatusType(row.status)" size="small">{{ taskStatusText(row.status) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="parsed_event_count" label="事件" width="75" align="center" />
        <el-table-column prop="alert_count" label="告警" width="75" align="center" />
        <el-table-column prop="created_at" label="创建时间" width="170">
          <template #default="{ row }">{{ formatTime(row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="90" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" @click.stop="openTask(row)">详情</el-button>
          </template>
        </el-table-column>
      </el-table>
    </section>

    <el-dialog v-model="detailOpen" title="检测任务详情" width="min(920px, 94vw)" destroy-on-close>
      <template v-if="selected">
        <el-descriptions :column="2" border size="small" class="task-desc">
          <el-descriptions-item label="任务 ID">
            <span class="mono">{{ selected.task_id }}</span>
          </el-descriptions-item>
          <el-descriptions-item label="引擎">{{ engineLabel(selected.engine) }} {{ selected.engine_version || '' }}</el-descriptions-item>
          <el-descriptions-item label="输入">{{ selected.input_type }} · {{ selected.input_reference }}</el-descriptions-item>
          <el-descriptions-item label="状态">
            <el-tag :type="taskStatusType(selected.status)" size="small">{{ taskStatusText(selected.status) }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="事件 / 告警">{{ selected.parsed_event_count }} / {{ selected.alert_count }}</el-descriptions-item>
          <el-descriptions-item label="原始目录"><span class="mono">{{ selected.raw_output_path }}</span></el-descriptions-item>
          <el-descriptions-item label="开始 / 结束" :span="2">
            {{ formatTime(selected.started_at) }} → {{ formatTime(selected.finished_at) }}
          </el-descriptions-item>
        </el-descriptions>

        <el-alert v-if="selected.error_message" :title="selected.error_message" type="error" show-icon :closable="false" class="inline-alert" />

        <div class="detail-actions">
          <router-link :to="{ path: '/events', query: { task_id: selected.task_id } }">
            <el-button size="small">查看该任务结构化事件</el-button>
          </router-link>
          <el-select v-model="logFile" size="small" class="log-select" @change="loadLogs(true)">
            <el-option v-for="file in logs?.files || []" :key="file.name" :label="`${file.name}（${formatBytes(file.size)}）`" :value="file.name" />
          </el-select>
          <el-button size="small" :icon="Refresh" :loading="logsLoading" @click="loadLogs(true)">读取日志</el-button>
        </div>

        <el-alert v-if="logError" :title="logError" type="error" show-icon :closable="false" class="inline-alert" />
        <pre v-loading="logsLoading" class="raw-log">{{ logs?.content || '暂无原始日志' }}</pre>
        <div class="log-foot">
          <span>{{ logs?.file || '—' }} · {{ formatBytes(logs?.total_size || 0) }} · offset {{ logs?.offset || 0 }}</span>
          <el-button v-if="logs?.truncated" size="small" @click="loadMoreLogs">加载更多（每次 32 KB）</el-button>
        </div>
      </template>
    </el-dialog>

    <p class="data-footnote">所有任务、事件与原始日志均由真实引擎产生；页面没有写死的检测结果。</p>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { CaretRight, Refresh, Search } from '@element-plus/icons-vue'

import { getApiErrorMessage } from '@/api/client'
import {
  createDetectionTask,
  getDetectionTask,
  getTaskLogs,
  listDetectionTasks,
  listSamples,
} from '@/api/detection'
import type {
  DetectionEngine,
  DetectionTask,
  DetectionTaskCreate,
  DetectionTaskStatus,
  HttpRequestSpec,
  SampleFile,
  TaskLogs,
} from '@/api/detection-types'

const route = useRoute()
const router = useRouter()

const engine = ref<DetectionEngine>('suricata')
const samples = ref<SampleFile[]>([])
const sample = ref('')
const method = ref<'GET' | 'POST'>('GET')
const path = ref('/')
const queryText = ref('')
const headersText = ref('{}')
const cookiesText = ref('{}')
const bodyKind = ref<'none' | 'json' | 'form' | 'raw'>('none')
const bodyText = ref('')

const tasks = ref<DetectionTask[]>([])
const taskTotal = ref(0)
const filterEngine = ref<DetectionEngine | ''>('')
const filterStatus = ref('')
const loading = ref(true)
const refreshing = ref(false)
const submitting = ref(false)
const error = ref('')

const detailOpen = ref(false)
const selected = ref<DetectionTask | null>(null)
const logs = ref<TaskLogs | null>(null)
const logFile = ref('')
const logOffset = ref(0)
const logsLoading = ref(false)
const logError = ref('')
let timer: number | undefined

const bodyPlaceholder = computed(() => {
  if (bodyKind.value === 'json') return '{"username":"admin"}'
  if (bodyKind.value === 'form') return 'username=admin&password=x'
  return '原始文本请求体'
})

function engineLabel(value: DetectionEngine): string {
  return { suricata: 'Suricata', zeek: 'Zeek', coraza: 'Coraza' }[value]
}

function shortId(value: string): string {
  return value.length > 18 ? `${value.slice(0, 8)}…${value.slice(-6)}` : value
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

function formatTime(value: string | null | undefined): string {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString('zh-CN', { hour12: false })
}

function formatBytes(value: number): string {
  if (value < 1024) return `${value} B`
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`
  return `${(value / 1024 / 1024).toFixed(2)} MB`
}

function parseObject(text: string, label: string): Record<string, string> {
  const trimmed = text.trim()
  if (!trimmed) return {}
  let value: unknown
  try {
    value = JSON.parse(trimmed)
  } catch {
    throw new Error(`${label} 必须是 JSON 对象`)
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} 必须是 JSON 对象`)
  }
  return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, String(item)]))
}

function parseQuery(text: string): Record<string, string> {
  const result: Record<string, string> = {}
  new URLSearchParams(text.trim()).forEach((value, key) => {
    result[key] = value
  })
  return result
}

function buildHttpSpec(): HttpRequestSpec {
  if (!path.value.startsWith('/')) throw new Error('请求路径必须以 / 开头')
  const spec: HttpRequestSpec = {
    method: method.value,
    path: path.value,
    query: parseQuery(queryText.value),
    headers: parseObject(headersText.value, '请求头'),
    cookies: parseObject(cookiesText.value, 'Cookie'),
  }
  if (bodyKind.value === 'json') {
    const value = JSON.parse(bodyText.value || '{}')
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('JSON 请求体必须是对象')
    spec.json_body = value as Record<string, unknown>
    spec.content_type = 'application/json'
  } else if (bodyKind.value === 'form') {
    spec.form_body = parseQuery(bodyText.value)
    spec.content_type = 'application/x-www-form-urlencoded'
  } else if (bodyKind.value === 'raw') {
    spec.body = bodyText.value
    spec.content_type = 'text/plain'
  }
  return spec
}

function handleEngineChange(value: DetectionEngine): void {
  if (value !== 'coraza' && !sample.value) sample.value = samples.value[0]?.name || ''
}

async function loadSamples(): Promise<void> {
  try {
    samples.value = await listSamples()
    if (!sample.value) sample.value = samples.value[0]?.name || ''
  } catch (requestError) {
    error.value = getApiErrorMessage(requestError)
  }
}

async function loadTasks(): Promise<void> {
  const params: { engine?: DetectionEngine; status?: string; limit: number } = { limit: 100 }
  if (filterEngine.value) params.engine = filterEngine.value
  if (filterStatus.value) params.status = filterStatus.value
  try {
    const response = await listDetectionTasks(params)
    tasks.value = response.items
    taskTotal.value = response.total
  } catch (requestError) {
    error.value = getApiErrorMessage(requestError)
  }
}

async function submitTask(): Promise<void> {
  error.value = ''
  submitting.value = true
  try {
    const payload: DetectionTaskCreate =
      engine.value === 'coraza'
        ? { engine: 'coraza', input_type: 'http', http: buildHttpSpec() }
        : { engine: engine.value, input_type: 'pcap', pcap_file: sample.value }
    if (payload.input_type === 'pcap' && !payload.pcap_file) throw new Error('请选择 PCAP 样本')
    const task = await createDetectionTask(payload)
    ElMessage.success(`任务已创建：${shortId(task.task_id)}`)
    await loadTasks()
    openTask(task)
  } catch (requestError) {
    error.value = getApiErrorMessage(requestError)
  } finally {
    submitting.value = false
  }
}

async function openTask(row: DetectionTask): Promise<void> {
  selected.value = row
  detailOpen.value = true
  logFile.value = ''
  logs.value = null
  logError.value = ''
  try {
    selected.value = await getDetectionTask(row.task_id)
    await loadLogs(true)
  } catch (requestError) {
    logError.value = getApiErrorMessage(requestError)
  }
}

async function loadLogs(reset: boolean): Promise<void> {
  if (!selected.value) return
  logsLoading.value = true
  logError.value = ''
  if (reset) logOffset.value = 0
  try {
    const response = await getTaskLogs(selected.value.task_id, {
      file: logFile.value || undefined,
      offset: logOffset.value,
      limit: 32768,
    })
    logFile.value = response.file || ''
    logs.value = response
  } catch (requestError) {
    logError.value = getApiErrorMessage(requestError)
  } finally {
    logsLoading.value = false
  }
}

function loadMoreLogs(): void {
  if (!logs.value) return
  logOffset.value = logs.value.offset + logs.value.limit
  void loadLogs(false)
}

async function refresh(): Promise<void> {
  refreshing.value = true
  try {
    await Promise.all([loadSamples(), loadTasks()])
  } finally {
    refreshing.value = false
  }
}

onMounted(async () => {
  const queryEngine = typeof route.query.engine === 'string' ? route.query.engine : ''
  if (queryEngine === 'suricata' || queryEngine === 'zeek' || queryEngine === 'coraza') {
    engine.value = queryEngine
  }
  await Promise.all([loadSamples(), loadTasks()])
  loading.value = false
  const initialTask = typeof route.query.task === 'string' ? route.query.task : ''
  if (initialTask) {
    const found = tasks.value.find((item) => item.task_id === initialTask)
    if (found) await openTask(found)
  }
  timer = window.setInterval(async () => {
    if (tasks.value.some((task) => task.status === 'pending' || task.status === 'running')) {
      await loadTasks()
      if (selected.value && (selected.value.status === 'pending' || selected.value.status === 'running')) {
        try {
          selected.value = await getDetectionTask(selected.value.task_id)
        } catch {
          // A transient refresh failure leaves the last known task visible.
        }
      }
    }
  }, 5000)
  const nextQuery = { ...route.query }
  delete nextQuery.task
  void router.replace({ query: nextQuery })
})

onBeforeUnmount(() => {
  if (timer) window.clearInterval(timer)
})
</script>

<style scoped>
.create-panel { padding-bottom: 8px; }
.form-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 0 16px;
}
.form-grid-3 { grid-template-columns: repeat(3, minmax(0, 1fr)); }
.full-width { width: 100%; }
.form-actions {
  display: flex;
  align-items: center;
  gap: 12px;
  padding-bottom: 14px;
}
.form-hint { color: #94a3b8; font-size: 12px; }
.task-filters {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.filter-select { width: 120px; }
.task-table :deep(.el-table__row) { cursor: pointer; }
.task-desc { margin-bottom: 12px; }
.detail-actions {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  margin: 12px 0;
}
.detail-actions a { text-decoration: none; }
.log-select { width: 220px; }
.raw-log {
  margin: 0;
  padding: 14px;
  max-height: 360px;
  overflow: auto;
  background: #0f172a;
  color: #dbeafe;
  border-radius: 10px;
  font-size: 12px;
  line-height: 1.55;
  white-space: pre-wrap;
  word-break: break-all;
}
.log-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-top: 10px;
  color: #94a3b8;
  font-size: 12px;
  flex-wrap: wrap;
}
@media (max-width: 900px) {
  .form-grid, .form-grid-3 { grid-template-columns: 1fr; }
}
</style>
