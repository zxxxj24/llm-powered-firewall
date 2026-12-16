<template>
  <el-table :data="events" row-key="id" class="dashboard-events" empty-text="当前条件下没有安全事件"
    @row-click="open($event.event_id)">
    <el-table-column label="时间" width="178">
      <template #default="{ row }"><span class="event-time">{{ formatTime(row.event_time) }}</span></template>
    </el-table-column>
    <el-table-column label="事件描述" min-width="250">
      <template #default="{ row }"><strong class="event-description">{{ description(row) }}</strong></template>
    </el-table-column>
    <el-table-column label="攻击类型" min-width="145">
      <template #default="{ row }"><span class="event-attack">{{ attackLabel(row) }}</span></template>
    </el-table-column>
    <el-table-column label="来源引擎" width="120">
      <template #default="{ row }"><span class="event-source">{{ sourceName(row.source) }}</span></template>
    </el-table-column>
    <el-table-column label="严重程度" width="116">
      <template #default="{ row }">
        <span class="severity-badge" :class="severityTone(row.severity)">{{ severityText(row.severity) }}</span>
      </template>
    </el-table-column>
    <el-table-column label="处置状态" width="140">
      <template #default="{ row }">
        <el-tag :type="disposition(row).tone" effect="light" class="event-disposition">{{ disposition(row).text }}</el-tag>
      </template>
    </el-table-column>
  </el-table>
</template>

<script setup lang="ts">
import type { SecurityEvent } from '@/api/types'
import { attackLabel, disposition, eventName, formatTime, sourceName } from './eventPresentation'

defineProps<{ events: SecurityEvent[] }>()
const emit = defineEmits<{ open: [id: string] }>()

function open(eventId: string) { emit('open', eventId) }
function description(row: SecurityEvent) {
  if (row.attack_type) return `${attackLabel(row)}攻击，疑似恶意请求`
  if (row.event_type === 'behavior_anomaly') return '异常网络连接，访问非常用端口'
  if (row.event_type === 'ids_alert') return '入侵检测告警，疑似异常流量'
  if (row.event_type === 'waf_rejection') return 'WAF 规则命中，疑似恶意请求'
  return eventName(row.event_type)
}
function severityText(level: number) {
  if (level >= 9) return '严重'
  if (level >= 7) return '高危'
  if (level >= 4) return '中危'
  if (level >= 1) return '低危'
  return '未分级'
}
function severityTone(level: number) {
  if (level >= 9) return 'severe'
  if (level >= 7) return 'high'
  if (level >= 4) return 'medium'
  if (level >= 1) return 'low'
  return 'none'
}
</script>

<style scoped>
.dashboard-events :deep(tbody tr) { cursor: pointer; }
.dashboard-events :deep(.el-table__inner-wrapper::before) { display: none; }
.dashboard-events :deep(th.el-table__cell) { height: 32px; padding: 5px 0; color: #8d9eb0; font-size: 11.5px; font-weight: 500; }
.dashboard-events :deep(td.el-table__cell) { height: 36px; padding: 5px 0; }
.event-time { color: #66788c; font-size: 12px; font-variant-numeric: tabular-nums; white-space: nowrap; }
.event-description { color: #243a52; font-size: 13px; font-weight: 600; }
.event-attack, .event-source { color: #52677d; font-size: 12px; }
.severity-badge { display: inline-flex; min-width: 54px; justify-content: center; padding: 4px 10px; border-radius: 7px; font-size: 11px; font-weight: 650; }
.severity-badge.severe { background: #fff0f1; color: #e24c5d; }
.severity-badge.high { background: #fff4e8; color: #dd8320; }
.severity-badge.medium { background: #fff8dc; color: #bf8e16; }
.severity-badge.low { background: #eafaf5; color: #1b9d70; }
.severity-badge.none { background: #f0f4f8; color: #8a9bb0; }
.event-disposition { border-radius: 20px; }
</style>
