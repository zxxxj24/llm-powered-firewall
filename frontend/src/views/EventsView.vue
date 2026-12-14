<template>
  <div class="events-page page-stack">
    <div class="section-heading">
      <div><h2>事件查询</h2><p>按攻击类别、来源与时间定位事件，查看请求证据和实际处置。</p></div>
      <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
    </div>

    <section class="panel filter-panel">
      <el-form :inline="true" class="filter-form event-filters" @submit.prevent="applyFilters">
        <el-form-item label="时间范围">
          <el-date-picker v-model="filters.time" type="datetimerange" range-separator="至"
            start-placeholder="开始时间" end-placeholder="结束时间" :editable="false" @change="timeChanged" />
        </el-form-item>
        <el-form-item label="攻击类型">
          <el-select v-model="filters.attack_type" placeholder="全部攻击类型" clearable filterable allow-create class="filter-select">
            <el-option v-for="(name, code) in attackTypes" :key="code" :label="name" :value="code" />
          </el-select>
        </el-form-item>
        <el-form-item label="事件种类">
          <el-select v-model="filters.event_type" placeholder="全部事件种类" clearable filterable allow-create class="filter-select">
            <el-option v-for="(name, code) in eventTypes" :key="code" :label="name" :value="code" />
          </el-select>
        </el-form-item>
        <el-form-item label="检测标签">
          <el-select v-model="filters.label" placeholder="全部检测标签" clearable class="filter-select">
            <el-option label="攻击" value="attack" /><el-option label="正常" value="normal" /><el-option label="未知" value="unknown" />
          </el-select>
        </el-form-item>
        <el-form-item label="数据来源">
          <el-select v-model="filters.source" placeholder="全部来源" clearable class="filter-select">
            <el-option label="Suricata" value="suricata" /><el-option label="Zeek" value="zeek" />
            <el-option label="Coraza" value="coraza" /><el-option label="应用观测" value="web_service" />
          </el-select>
        </el-form-item>
        <el-form-item label="源 IP">
          <el-input v-model="filters.src_ip" placeholder="IPv4 或 IPv6" clearable class="filter-input" />
        </el-form-item>
        <el-form-item label="检测任务">
          <el-input v-model="filters.detection_task_id" placeholder="任务 UUID" clearable class="filter-input" />
        </el-form-item>
        <el-form-item>
          <el-button native-type="submit" type="primary" :icon="Search">查询</el-button>
          <el-button @click="resetFilters">重置</el-button>
        </el-form-item>
      </el-form>
    </section>

    <el-alert v-if="error" :title="error" type="error" show-icon :closable="false" />

    <section v-loading="loading" class="panel table-panel">
      <div class="panel-heading">
        <div><h3>安全事件</h3><p>{{ total }} 条匹配<span v-if="total"> · 第 {{ page }} / {{ pages }} 页</span></p></div>
      </div>
      <EventTriageTable :events="events" @open="openEvent" />
      <div v-if="total > 0" class="pagination-wrap">
        <el-pagination
          v-model:current-page="page" v-model:page-size="pageSize" :page-sizes="[10, 20, 50, 100]"
          :total="total" background layout="total, sizes, prev, pager, next, jumper"
          @current-change="load" @size-change="resize"
        />
      </div>
    </section>
    <EventInvestigationDrawer :event-id="eventId" @close="openEvent(null)" />
  </div>
</template>

<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { Refresh, Search } from '@element-plus/icons-vue'
import { getApiErrorMessage } from '@/api/client'
import { listEvents } from '@/api/events'
import type { EventLabel, EventQuery, SecurityEvent } from '@/api/types'
import EventInvestigationDrawer from './EventInvestigationDrawer.vue'
import EventTriageTable from './EventTriageTable.vue'
import { attackTypes, eventTypes } from './eventPresentation'

const route = useRoute()
const router = useRouter()
const eventId = computed(() => routeString('event') || null)
const filters = reactive({
  label: '' as EventLabel | '', event_type: '', attack_type: '', source: '', src_ip: '',
  detection_task_id: '', time: null as [Date, Date] | null,
})
const events = ref<SecurityEvent[]>([])
const total = ref(0)
const pages = ref(0)
const page = ref(1)
const pageSize = ref(20)
const loading = ref(false)
const error = ref('')
let originalTime: { start: string; end: string; exclusive: boolean } | null = null
let revision = 0

function routeString(key: string) {
  const value = route.query[key]
  return typeof value === 'string' ? value : ''
}

async function load() {
  const request = ++revision
  loading.value = true
  error.value = ''
  const query: EventQuery = { page: page.value, page_size: pageSize.value }
  if (filters.label) query.label = filters.label
  for (const key of ['attack_type', 'event_type', 'source', 'src_ip', 'detection_task_id'] as const) {
    const value = filters[key]?.trim()
    if (value) query[key] = value
  }
  if (filters.time) {
    query.start_time = originalTime?.start || filters.time[0].toISOString()
    query.end_time = originalTime?.end || filters.time[1].toISOString()
    query.end_time_exclusive = originalTime?.exclusive
  }
  try {
    const response = await listEvents(query)
    if (request !== revision) return
    events.value = response.items
    total.value = response.total
    pages.value = response.pages
  } catch (cause) {
    if (request !== revision) return
    error.value = getApiErrorMessage(cause)
    events.value = []
    total.value = pages.value = 0
  } finally {
    if (request === revision) loading.value = false
  }
}

function timeChanged() { originalTime = null }

function applyFilters() {
  page.value = 1
  void load()
}

function resetFilters() {
  Object.assign(filters, { label: '', event_type: '', attack_type: '', source: '', src_ip: '', detection_task_id: '', time: null })
  originalTime = null
  if (Object.keys(route.query).some(key => key !== 'event')) {
    void router.replace({ query: eventId.value ? { event: eventId.value } : {} })
  } else applyFilters()
}

function resize() { applyFilters() }

function openEvent(id: string | null) {
  void router.replace({ query: { ...route.query, event: id || undefined } })
}

watch(() => ['label', 'attack_type', 'event_type', 'source', 'task_id', 'start_time', 'end_time', 'end_time_exclusive']
  .map(routeString).join('\n'), () => {
  const label = routeString('label')
  filters.label = label === 'attack' || label === 'normal' || label === 'unknown' ? label : ''
  filters.attack_type = routeString('attack_type')
  filters.event_type = routeString('event_type')
  filters.source = routeString('source')
  filters.detection_task_id = routeString('task_id')
  const start = routeString('start_time')
  const end = routeString('end_time')
  if (Number.isFinite(Date.parse(start)) && Number.isFinite(Date.parse(end))) {
    originalTime = { start, end, exclusive: routeString('end_time_exclusive') === 'true' }
    filters.time = [new Date(start), new Date(end)]
  } else {
    originalTime = null
    filters.time = null
  }
  applyFilters()
}, { immediate: true })
</script>

<style scoped>
.event-filters .el-form-item { margin-bottom: 10px; }
.event-filters :deep(.el-date-editor) { max-width: 100%; }
</style>
