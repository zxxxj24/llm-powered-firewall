<template>
  <div class="executions-page page-stack">
    <el-alert v-if="error" :title="error" type="warning" :closable="false" show-icon />

    <section class="panel">
      <div class="panel-heading execution-heading">
        <div>
          <h3>策略执行记录</h3>
          <p>动态策略状态与执行审计；数据库状态不等同于目标端已经阻断。</p>
        </div>
        <el-button :icon="Refresh" :loading="loading" circle aria-label="刷新执行记录" @click="load" />
      </div>
      <el-table v-loading="loading" :data="policies" row-key="policy_id" empty-text="暂无策略执行记录">
        <el-table-column label="状态" width="120">
          <template #default="{ row }">
            <el-tag :type="stateType(row.state)" effect="light">{{ stateLabel(row.state) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="策略" min-width="240">
          <template #default="{ row }">
            <strong class="policy-name">{{ row.name }}</strong>
            <small>{{ row.source }} · {{ row.created_by }}</small>
          </template>
        </el-table-column>
        <el-table-column label="动作" width="90">
          <template #default="{ row }">
            <el-tag :type="row.action === 'block' ? 'danger' : 'warning'" effect="plain">{{ row.action }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="目标" min-width="190">
          <template #default="{ row }"><code>{{ selectorText(row.selector) }}</code></template>
        </el-table-column>
        <el-table-column label="到期" width="180">
          <template #default="{ row }">{{ formatTime(row.expires_at) }}</template>
        </el-table-column>
        <el-table-column label="最近错误" min-width="160">
          <template #default="{ row }"><span class="policy-error">{{ row.last_error || '—' }}</span></template>
        </el-table-column>
      </el-table>
    </section>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { Refresh } from '@element-plus/icons-vue'
import { getApiErrorMessage } from '@/api/client'
import { listPolicies } from '@/api/policies'
import type { Policy } from '@/api/policies'

const policies = ref<Policy[]>([])
const loading = ref(true)
const error = ref('')

function stateLabel(state: string) {
  return {
    proposed: '待校验', pending: '待执行', validated: '待批准', approved: '待执行',
    active: '生效中', expired: '已过期', revoked: '已撤销', revoke_requested: '撤销中', failed: '执行失败',
  }[state] ?? state
}
function stateType(state: string): 'success' | 'warning' | 'danger' | 'info' {
  if (state === 'active') return 'success'
  if (['pending', 'proposed', 'validated', 'approved', 'revoke_requested'].includes(state)) return 'warning'
  if (state === 'failed') return 'danger'
  return 'info'
}
function selectorText(selector: Record<string, unknown>) {
  const src = String(selector.src_ip ?? '')
  const dst = selector.dst_ip ? ` → ${selector.dst_ip}` : ''
  const direction = selector.direction ? ` (${selector.direction})` : ''
  return `${src}${dst}${direction}`
}
function formatTime(value: string | null) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return new Intl.DateTimeFormat('zh-CN', {
    year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
  }).format(date)
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    policies.value = (await listPolicies({ limit: 100 })).items
  } catch (cause) {
    error.value = getApiErrorMessage(cause)
  } finally {
    loading.value = false
  }
}

onMounted(load)
</script>

<style scoped>
.execution-heading { align-items: center; }
.policy-name { display: block; color: #243d58; font-size: 13px; }
.policy-name + small { display: block; margin-top: 3px; color: #94a4b5; font-size: 10.5px; }
.executions-page code { color: #576d83; font-size: 11px; }
.policy-error { color: #b96a72; font-size: 11px; }
</style>
