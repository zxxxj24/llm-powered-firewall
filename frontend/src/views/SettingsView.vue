<template>
  <div class="settings-page page-stack" v-loading="loading">
    <el-alert v-if="error" :title="error" type="warning" :closable="false" show-icon />

    <div class="settings-grid">
      <section class="panel">
        <div class="panel-heading">
          <div><h3>服务状态</h3><p>来自后端健康检查与数据库连通性检查</p></div>
          <span class="settings-state" :class="{ online: online }"><i />{{ online ? '运行正常' : '检查中/异常' }}</span>
        </div>
        <dl class="settings-list">
          <div><dt>后端 API</dt><dd>{{ health?.status === 'ok' ? '运行中' : '不可用' }}</dd></div>
          <div><dt>PostgreSQL</dt><dd>{{ ready?.status === 'ready' ? '已连接' : '不可用' }}</dd></div>
          <div><dt>服务版本</dt><dd>{{ health?.version || version }}</dd></div>
          <div><dt>运行环境</dt><dd>{{ health?.environment || '未知' }}</dd></div>
          <div><dt>已运行</dt><dd>{{ uptime }}</dd></div>
          <div><dt>检查时间</dt><dd>{{ checkedAt }}</dd></div>
        </dl>
      </section>

      <section class="panel">
        <div class="panel-heading"><div><h3>研判队列</h3><p>分析请求只读取后端生成的聚合摘要</p></div></div>
        <dl class="settings-list">
          <div><dt>待研判</dt><dd>{{ pending }} 条</dd></div>
        </dl>
        <p class="settings-note">设置项来自运行环境，不在浏览器端持久化。敏感配置和密钥不会下发到前端。</p>
      </section>
    </div>

    <section class="panel">
      <div class="panel-heading"><div><h3>安全边界</h3><p>当前版本的明确限制</p></div></div>
      <ul class="boundary-list">
        <li>LLM 只接收后端生成的脱敏聚合摘要，不接触原始流量、工具或执行权限。</li>
        <li>静态规则与实际动态执行分开记录；策略创建不等于目标端已经阻断。</li>
        <li>当前未启用登录、RBAC、多租户和 HTTPS 解密。</li>
        <li>Web 复核默认先观察，真实限速和挑战需要独立的执行与验证链路。</li>
      </ul>
    </section>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { getApiErrorMessage } from '@/api/client'
import { getHealth, getReady } from '@/api/health'
import { listAnalysisRequests } from '@/api/analysis'
import type { HealthResponse, ReadyResponse } from '@/api/types'
import { version } from '../../package.json'

const health = ref<HealthResponse | null>(null)
const ready = ref<ReadyResponse | null>(null)
const pending = ref(0)
const loading = ref(true)
const error = ref('')

const online = computed(() => health.value?.status === 'ok' && ready.value?.status === 'ready')
const uptime = computed(() => {
  const seconds = health.value?.uptime_seconds ?? 0
  if (!seconds) return '—'
  const hours = Math.floor(seconds / 3600)
  const minutes = Math.floor((seconds % 3600) / 60)
  return hours ? `${hours} 小时 ${minutes} 分钟` : `${minutes} 分钟`
})
const checkedAt = computed(() => {
  const value = health.value?.timestamp
  if (!value) return '—'
  return new Intl.DateTimeFormat('zh-CN', {
    year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
  }).format(new Date(value))
})

async function load() {
  loading.value = true
  error.value = ''
  const [healthResult, readyResult, queueResult] = await Promise.allSettled([
    getHealth(), getReady(), listAnalysisRequests({ status: 'queued', limit: 1 }),
  ])
  if (healthResult.status === 'fulfilled') health.value = healthResult.value
  if (readyResult.status === 'fulfilled') ready.value = readyResult.value
  if (queueResult.status === 'fulfilled') pending.value = queueResult.value.total
  if (healthResult.status === 'rejected') error.value = getApiErrorMessage(healthResult.reason)
  loading.value = false
}

onMounted(load)
</script>

<style scoped>
.settings-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 18px; }
.settings-state { display: inline-flex; align-items: center; gap: 6px; color: #d18a37; font-size: 11px; }
.settings-state i { width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
.settings-state.online { color: #1fa475; }
.settings-list { display: grid; gap: 0; margin: 0; }
.settings-list div { display: flex; justify-content: space-between; gap: 20px; padding: 11px 0; border-bottom: 1px solid #eef3f9; }
.settings-list div:last-child { border-bottom: 0; }
.settings-list dt { color: #7e90a4; font-size: 12px; }
.settings-list dd { margin: 0; color: #2c4660; font-size: 12px; font-weight: 600; text-align: right; }
.settings-note { margin: 16px 0 0; color: #95a6b7; font-size: 11px; line-height: 1.7; }
.boundary-list { display: grid; gap: 12px; margin: 0; padding-left: 19px; color: #5a7187; font-size: 12px; line-height: 1.7; }
@media (max-width: 1000px) { .settings-grid { grid-template-columns: minmax(0, 1fr); } }
</style>
