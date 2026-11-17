<template>
  <div class="events-page page-stack">
    <div class="section-heading">
      <div>
        <h2>事件查询</h2>
        <p>从 PostgreSQL 读取统一安全事件，支持分页与基础筛选；不包含前端模拟数据。</p>
      </div>
      <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
    </div>

    <section class="panel filter-panel">
      <el-form :inline="true" class="filter-form" @submit.prevent>
        <el-form-item label="标签">
          <el-select v-model="filters.label" placeholder="全部标签" clearable class="filter-select">
            <el-option label="正常 normal" value="normal" />
            <el-option label="攻击 attack" value="attack" />
            <el-option label="未知 unknown" value="unknown" />
          </el-select>
        </el-form-item>
        <el-form-item label="事件类型">
          <el-input
            v-model="filters.event_type"
            placeholder="如 http_request"
            clearable
            class="filter-input"
            @keyup.enter="applyFilters"
          />
        </el-form-item>
        <el-form-item label="数据来源">
          <el-select v-model="filters.source" placeholder="全部来源" clearable class="filter-select">
            <el-option label="Suricata" value="suricata" />
            <el-option label="Zeek" value="zeek" />
            <el-option label="Coraza" value="coraza" />
          </el-select>
        </el-form-item>
        <el-form-item label="检测任务">
          <el-input
            v-model="filters.detection_task_id"
            placeholder="task UUID"
            clearable
            class="filter-input"
            @keyup.enter="applyFilters"
          />
        </el-form-item>
        <el-form-item label="源 IP">
          <el-input
            v-model="filters.src_ip"
            placeholder="如 192.0.2.10"
            clearable
            class="filter-input"
            @keyup.enter="applyFilters"
          />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :icon="Search" @click="applyFilters">查询</el-button>
          <el-button @click="resetFilters">重置</el-button>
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
          <h3>安全事件</h3>
          <p>
            共 {{ total }} 条<span v-if="total > 0"> · 第 {{ page }} / {{ pages }} 页</span>
          </p>
        </div>
        <el-tag effect="plain" round>{{ pageSize }} 条 / 页</el-tag>
      </div>

      <el-table
        v-loading="loading"
        :data="events"
        class="events-table"
        row-key="id"
        empty-text="暂无安全事件"
      >
        <el-table-column prop="event_id" label="事件 ID" width="190" show-overflow-tooltip>
          <template #default="{ row }">
            <span class="mono event-id" :title="row.event_id">{{ row.event_id }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="event_time" label="发生时间" width="160">
          <template #default="{ row }">{{ formatTime(row.event_time) }}</template>
        </el-table-column>
        <el-table-column prop="source" label="来源" width="90" />
        <el-table-column prop="event_type" label="事件类型" width="115" />
        <el-table-column prop="protocol" label="协议" width="70">
          <template #default="{ row }">
            <el-tag v-if="row.protocol" size="small" effect="plain">{{ row.protocol }}</el-tag>
            <span v-else class="text-muted">—</span>
          </template>
        </el-table-column>
        <el-table-column label="源 IP" width="150">
          <template #default="{ row }">
            <span class="mono">{{ row.src_ip || '—' }}</span>
            <span v-if="row.src_port" class="port">:{{ row.src_port }}</span>
          </template>
        </el-table-column>
        <el-table-column label="目的 IP" width="150">
          <template #default="{ row }">
            <span class="mono">{{ row.dst_ip || '—' }}</span>
            <span v-if="row.dst_port" class="port">:{{ row.dst_port }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="severity" label="严重度" width="75" align="center">
          <template #default="{ row }">
            <span class="severity-pill" :class="severityClass(row.severity)">
              {{ row.severity }}
            </span>
          </template>
        </el-table-column>
        <el-table-column prop="label" label="标签" width="80" align="center">
          <template #default="{ row }">
            <el-tag :type="labelType(row.label)" effect="dark" size="small">
              {{ labelText(row.label) }}
            </el-tag>
          </template>
        </el-table-column>
        <template #empty>
          <el-empty description="暂无安全事件" :image-size="80" />
        </template>
      </el-table>

      <div v-if="total > 0" class="pagination-wrap">
        <el-pagination
          v-model:current-page="page"
          v-model:page-size="pageSize"
          :page-sizes="[10, 20, 50, 100]"
          :total="total"
          background
          layout="total, sizes, prev, pager, next, jumper"
          @current-change="handlePageChange"
          @size-change="handleSizeChange"
        />
      </div>
    </section>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { Refresh, Search } from '@element-plus/icons-vue'

import { getApiErrorMessage } from '@/api/client'
import { listEvents } from '@/api/events'
import type { EventLabel, EventQuery, SecurityEvent } from '@/api/types'

const route = useRoute()

const filters = reactive<{
  label: EventLabel | ''
  event_type: string
  source: string
  src_ip: string
  detection_task_id: string
}>({
  label: '',
  event_type: '',
  source: '',
  src_ip: '',
  detection_task_id: '',
})

const events = ref<SecurityEvent[]>([])
const total = ref(0)
const pages = ref(0)
const page = ref(1)
const pageSize = ref(20)
const loading = ref(false)
const error = ref('')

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
  loading.value = true
  error.value = ''
  const query: EventQuery = {
    page: page.value,
    page_size: pageSize.value,
  }
  if (filters.label) query.label = filters.label
  if (filters.event_type.trim()) query.event_type = filters.event_type.trim()
  if (filters.source.trim()) query.source = filters.source.trim()
  if (filters.src_ip.trim()) query.src_ip = filters.src_ip.trim()
  if (filters.detection_task_id.trim()) query.detection_task_id = filters.detection_task_id.trim()

  try {
    const response = await listEvents(query)
    events.value = response.items
    total.value = response.total
    pages.value = response.pages
  } catch (requestError) {
    error.value = getApiErrorMessage(requestError)
    events.value = []
    total.value = 0
    pages.value = 0
  } finally {
    loading.value = false
  }
}

function applyFilters(): void {
  page.value = 1
  void load()
}

function resetFilters(): void {
  filters.label = ''
  filters.event_type = ''
  filters.source = ''
  filters.src_ip = ''
  filters.detection_task_id = ''
  page.value = 1
  void load()
}

function handlePageChange(value: number): void {
  page.value = value
  void load()
}

function handleSizeChange(value: number): void {
  pageSize.value = value
  page.value = 1
  void load()
}

onMounted(() => {
  const taskId = route.query.task_id
  if (typeof taskId === 'string') filters.detection_task_id = taskId
  void load()
})
</script>
