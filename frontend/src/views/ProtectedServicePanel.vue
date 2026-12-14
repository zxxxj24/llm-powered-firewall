<template>
  <section v-loading="loading && !profile" class="panel service-profile">
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <template v-if="profile">
      <div class="panel-heading">
        <h3>{{ profile.service_id }}</h3>
        <p class="text-muted">近 {{ profile.window_seconds }} 秒观测 ·
          此前 {{ profile.baseline_seconds / 60 }} 分钟基线 ·
          更新于 {{ new Date(profile.observed_at).toLocaleTimeString('zh-CN', { hour12: false }) }}</p>
      </div>
      <p class="text-muted">覆盖率以应用上报的请求为分母。</p>
      <el-alert v-if="profile.truncated" title="达到统计上限，当前结果可能不完整"
        type="warning" :closable="false" />
      <el-empty v-if="!profile.routes.length && !loading" description="当前窗口没有应用路由观测" :image-size="70" />
      <el-table v-if="profile.routes.length" :data="profile.routes" stripe row-key="route_group">
        <el-table-column prop="route_group" label="路由组" min-width="125" />
        <el-table-column prop="requests" label="应用请求" min-width="90" />
        <el-table-column label="采集覆盖" min-width="170">
          <template #default="{ row }">
            <div>可信会话 {{ coverage(row.trusted_session_requests, row.requests) }}</div>
            <div>WAF 完整审计 {{ coverage(row.waf_complete_requests, row.requests) }}</div>
          </template>
        </el-table-column>
        <el-table-column label="常见响应" min-width="150">
          <template #default="{ row }">{{ summarizeStatuses(row.status_counts) }}</template>
        </el-table-column>
        <el-table-column label="路由基线" min-width="170">
          <template #default="{ row }">
            {{ row.baseline_p95_per_half === null ? '基线样本不足' : `${row.baseline_p95_per_half} 次 / 30 秒（p95）` }}
            <div class="text-muted">{{ row.baseline_peer_sessions }} 个历史成功会话</div>
          </template>
        </el-table-column>
        <el-table-column label="异常提示" min-width="200">
          <template #default="{ row }">
            <template v-if="row.investigate_service_fault">
              <strong class="fault">排查服务故障</strong>
              <div>{{ row.affected_previously_healthy_sessions }} 个既往成功会话出现 5xx</div>
            </template>
            <div v-else-if="row.deviating_sessions">{{ row.deviating_sessions }} 个会话持续偏离基线</div>
            <span v-else class="text-muted">—</span>
          </template>
        </el-table-column>
      </el-table>
    </template>
  </section>
</template>

<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { getProtectedService, type ProtectedService } from '@/api/protectedServices'
import { getApiErrorMessage } from '@/api/client'

const profile = ref<ProtectedService | null>(null)
const loading = ref(false)
const error = ref('')
let refreshTimer: number | undefined

function coverage(count: number, total: number) {
  return total ? `${Math.round(count * 100 / total)}%（${count}/${total}）` : '—'
}

function summarizeStatuses(statuses: Record<string, number>) {
  return Object.entries(statuses).sort(([a, n], [b, m]) => m - n || Number(a) - Number(b))
    .slice(0, 5).map(([status, count]) => `${status} × ${count}`).join(' · ')
}

async function load() {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try {
    profile.value = await getProtectedService()
  } catch (cause) {
    profile.value = null
    error.value = getApiErrorMessage(cause)
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  void load()
  refreshTimer = window.setInterval(load, 5000)
})
onUnmounted(() => window.clearInterval(refreshTimer))
defineExpose({ load })
</script>

<style scoped>
.service-profile { min-width: 0; padding: 20px; }
.fault { color: var(--warning); }
</style>
