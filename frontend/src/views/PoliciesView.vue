<template>
  <div class="policies-page page-stack">
    <div class="section-heading">
      <div>
        <h2>响应策略</h2>
        <p>
          策略中心记录判定与执行审计；Zeek 行为异常可自动生成封禁策略，
          由执行器写入 Suricata 动态数据集并产生内联 DROP。
        </p>
      </div>
      <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
    </div>

    <section class="panel create-panel">
      <div class="panel-heading">
        <div>
          <h3>手工封禁</h3>
          <p>仅支持源 IP 范围；TTL 到期或撤销后由执行器移除数据集条目。</p>
        </div>
      </div>
      <el-form :inline="true" class="create-form" @submit.prevent>
        <el-form-item label="名称">
          <el-input v-model="form.name" placeholder="如：临时封禁扫描源" class="wide-input" />
        </el-form-item>
        <el-form-item label="源 IP">
          <el-input v-model="form.srcIp" placeholder="192.0.2.10" class="ip-input" />
        </el-form-item>
        <el-form-item label="TTL(s)">
          <el-input-number v-model="form.ttl" :min="30" :max="86400" :step="30" />
        </el-form-item>
        <el-form-item label="原因">
          <el-input v-model="form.reason" placeholder="必须填写可审计的原因" class="wide-input" />
        </el-form-item>
        <el-form-item>
          <el-button type="danger" :icon="Plus" :loading="submitting" @click="submit">
            创建封禁
          </el-button>
        </el-form-item>
      </el-form>
    </section>

    <el-alert
      v-if="error"
      :title="error"
      type="error"
      show-icon
      :closable="false"
      class="inline-alert"
    />

    <section class="panel table-panel">
      <div class="panel-heading">
        <div>
          <h3>策略与执行记录</h3>
          <p>共 {{ total }} 条策略；状态为数据库审计状态，不代表目标端已被阻断。</p>
        </div>
        <el-tag effect="plain" round>{{ activeCount }} 条生效中</el-tag>
      </div>

      <el-table v-loading="loading" :data="policies" stripe class="policy-table">
        <el-table-column label="状态" width="130">
          <template #default="{ row }">
            <el-tag :type="stateType(row.state)" effect="light">{{ stateLabel(row.state) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="策略" min-width="220">
          <template #default="{ row }">
            <div class="policy-name">{{ row.name }}</div>
            <div class="policy-meta">
              {{ row.source }} · {{ row.created_by }} ·
              {{ formatTime(row.created_at) }}
            </div>
          </template>
        </el-table-column>
        <el-table-column label="动作" width="90">
          <template #default="{ row }">
            <el-tag :type="row.action === 'block' ? 'danger' : 'warning'" effect="plain">
              {{ row.action }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="选择器" min-width="210">
          <template #default="{ row }">
            <code class="selector">{{ selectorText(row.selector) }}</code>
          </template>
        </el-table-column>
        <el-table-column label="TTL / 到期" width="180">
          <template #default="{ row }">
            <div>{{ row.ttl_seconds }}s</div>
            <div class="policy-meta">{{ row.expires_at ? formatTime(row.expires_at) : '—' }}</div>
          </template>
        </el-table-column>
        <el-table-column label="原因 / 证据" min-width="240">
          <template #default="{ row }">
            <div class="reason">{{ row.reason }}</div>
            <div class="policy-meta">{{ row.evidence_event_id || '无关联事件' }}</div>
            <div v-if="row.last_error" class="policy-error">{{ row.last_error }}</div>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="110" fixed="right">
          <template #default="{ row }">
            <el-button
              size="small"
              type="warning"
              plain
              :disabled="!canRevoke(row.state)"
              @click="revoke(row)"
            >
              撤销
            </el-button>
          </template>
        </el-table-column>
      </el-table>
    </section>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Refresh } from '@element-plus/icons-vue'

import { createPolicy, listPolicies, revokePolicy } from '@/api/policies'
import type { Policy, PolicyState } from '@/api/policies'
import { getApiErrorMessage } from '@/api/client'

const policies = ref<Policy[]>([])
const total = ref(0)
const loading = ref(true)
const submitting = ref(false)
const error = ref('')

const form = reactive({
  name: '手工封禁',
  srcIp: '',
  ttl: 300,
  reason: '',
})

const activeCount = computed(
  () => policies.value.filter((item) => item.state === 'active' || item.state === 'pending').length,
)

async function load() {
  loading.value = true
  error.value = ''
  try {
    const data = await listPolicies({ limit: 200 })
    policies.value = data.items
    total.value = data.total
  } catch (err) {
    error.value = getApiErrorMessage(err)
  } finally {
    loading.value = false
  }
}

async function submit() {
  error.value = ''
  if (!form.srcIp.trim() || !form.reason.trim()) {
    error.value = '源 IP 和原因不能为空。'
    return
  }
  submitting.value = true
  try {
    await createPolicy({
      name: form.name.trim() || '手工封禁',
      action: 'block',
      ttl_seconds: form.ttl,
      reason: form.reason.trim(),
      selector: { src_ip: form.srcIp.trim(), direction: 'both', protocol: 'any' },
    })
    ElMessage.success('策略已创建，等待执行器应用。')
    form.srcIp = ''
    form.reason = ''
    await load()
  } catch (err) {
    error.value = getApiErrorMessage(err)
  } finally {
    submitting.value = false
  }
}

async function revoke(policy: Policy) {
  error.value = ''
  try {
    await revokePolicy(policy.policy_id)
    ElMessage.success('已提交撤销请求。')
    await load()
  } catch (err) {
    error.value = getApiErrorMessage(err)
  }
}

function canRevoke(state: PolicyState): boolean {
  return state === 'pending' || state === 'active' || state === 'failed'
}

function stateLabel(state: PolicyState): string {
  return {
    proposed: '待校验',
    pending: '待执行',
    validated: '待批准',
    approved: '待执行',
    active: '生效中',
    expired: '已过期',
    revoked: '已撤销',
    revoke_requested: '撤销中',
    failed: '执行失败',
  }[state]
}

function stateType(state: PolicyState): 'success' | 'warning' | 'danger' | 'info' {
  if (state === 'active') return 'success'
  if (['proposed', 'pending', 'validated', 'approved', 'revoke_requested'].includes(state)) return 'warning'
  if (state === 'failed') return 'danger'
  return 'info'
}

function selectorText(selector: Record<string, unknown>): string {
  const src = String(selector.src_ip ?? '')
  const dst = selector.dst_ip ? ` → ${selector.dst_ip}` : ''
  const direction = selector.direction ? ` (${selector.direction})` : ''
  return `${src}${dst}${direction}`
}

function formatTime(value: string): string {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return new Intl.DateTimeFormat('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }).format(date)
}

onMounted(load)
</script>

<style scoped>
.create-panel {
  padding-bottom: 8px;
}

.create-form {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 10px;
  align-items: center;
}

.wide-input {
  width: 230px;
}

.ip-input {
  width: 160px;
}

.policy-table {
  width: 100%;
}

.policy-name {
  font-weight: 600;
  color: #0f172a;
}

.policy-meta {
  margin-top: 2px;
  color: #64748b;
  font-size: 12px;
}

.policy-error {
  margin-top: 4px;
  color: #b91c1c;
  font-size: 12px;
  word-break: break-word;
}

.selector {
  color: #1e293b;
  font-size: 12px;
  word-break: break-all;
}

.reason {
  color: #334155;
  font-size: 13px;
  line-height: 1.45;
  word-break: break-word;
}
</style>
