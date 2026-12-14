<template>
  <el-table :data="events" row-key="id" class="triage-table" empty-text="当前条件下没有安全事件"
    @row-click="open($event.event_id)">
    <el-table-column label="发生时间" width="164">
      <template #default="{ row }"><span class="triage-time">{{ formatTime(row.event_time) }}</span></template>
    </el-table-column>
    <el-table-column label="攻击类型 / 可疑行为" min-width="174">
      <template #default="{ row }">
        <strong class="triage-title">{{ attackLabel(row) }}</strong>
        <small class="triage-secondary" :title="row.event_type">{{ eventName(row.event_type) }}</small>
      </template>
    </el-table-column>
    <el-table-column label="来源与目标" min-width="170">
      <template #default="{ row }">
        <strong class="triage-title">{{ sourceName(row.source) }}<template v-if="row.protocol"> · {{ row.protocol }}</template></strong>
        <small v-if="row.src_ip || row.dst_ip" class="triage-secondary mono">
          {{ endpoint(row.src_ip, row.src_port) }} → {{ endpoint(row.dst_ip, row.dst_port) }}
        </small>
        <small v-else class="triage-secondary">{{ row.normalized_data?.service_id || '地址未采集' }}</small>
      </template>
    </el-table-column>
    <el-table-column label="严重度" width="75" align="center">
      <template #default="{ row }"><span class="severity-pill" :class="severityClass(row.severity)">{{ row.severity }}</span></template>
    </el-table-column>
    <el-table-column label="处置状态" width="153">
      <template #default="{ row }"><el-tag :type="disposition(row).tone" effect="light">{{ disposition(row).text }}</el-tag></template>
    </el-table-column>
    <el-table-column label="操作" width="104" align="right">
      <template #default="{ row }">
        <el-button link type="primary" :aria-label="`查看证据 ${row.event_id}`" @click.stop="open(row.event_id)">查看证据</el-button>
      </template>
    </el-table-column>
  </el-table>
  <div class="triage-compact">
    <p v-if="!events.length" class="text-muted">当前条件下没有安全事件</p>
    <button v-for="row in events" :key="row.id" type="button" class="triage-event"
      :aria-label="`查看证据 ${row.event_id}`" @click="open(row.event_id)">
      <span class="triage-event-top">
        <strong class="triage-title">{{ attackLabel(row) === '—' ? eventName(row.event_type) : attackLabel(row) }}</strong>
        <el-tag :type="disposition(row).tone" effect="light" size="small">{{ disposition(row).text }}</el-tag>
      </span>
      <span class="triage-secondary">{{ formatTime(row.event_time) }} · {{ sourceName(row.source) }}
        · 严重度 {{ row.severity }}</span>
      <span v-if="row.src_ip || row.dst_ip" class="triage-secondary mono">
        {{ endpoint(row.src_ip, row.src_port) }} → {{ endpoint(row.dst_ip, row.dst_port) }}
      </span>
      <span class="triage-event-bottom"><span>{{ eventName(row.event_type) }}</span><span>查看证据 →</span></span>
    </button>
  </div>
</template>

<script setup lang="ts">
import type { SecurityEvent } from '@/api/types'
import { attackLabel, disposition, endpoint, eventName, formatTime, severityClass, sourceName } from './eventPresentation'

defineProps<{ events: SecurityEvent[] }>()
const emit = defineEmits<{ open: [id: string] }>()
function open(eventId: string) { emit('open', eventId) }
</script>

<style scoped>
.triage-table :deep(tbody tr) { cursor: pointer; }
.triage-time { font-variant-numeric: tabular-nums; }
.triage-title { display: block; color: var(--text); font-weight: 650; }
.triage-secondary { display: block; margin-top: 2px; color: var(--muted); overflow-wrap: anywhere; }
.triage-compact { display: none; }
@media (max-width: 1050px) {
  .triage-table { display: none; }
  .triage-compact { display: grid; gap: 8px; }
  .triage-event { width: 100%; padding: 10px 12px; text-align: left; cursor: pointer; font: inherit;
    background: var(--panel-bg); border: 1px solid var(--border); border-radius: 8px; }
  .triage-event:hover, .triage-event:focus-visible { border-color: var(--primary); background: var(--primary-soft); }
  .triage-event-top, .triage-event-bottom { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .triage-event-bottom { margin-top: 6px; color: var(--muted); font-size: 12px; }
  .triage-event-bottom span:last-child { color: var(--primary); }
}
</style>
