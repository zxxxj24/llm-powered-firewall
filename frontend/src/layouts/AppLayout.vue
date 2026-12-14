<template>
  <div class="app-shell">
    <aside class="sidebar">
      <router-link to="/" class="brand" aria-label="LLM Firewall 首页">
        <img :src="logo" alt="" class="brand-logo" />
        <div class="brand-text">
          <span class="brand-name">LLM Firewall</span>
        </div>
      </router-link>

      <nav class="nav" aria-label="安全运营">
        <router-link to="/" class="nav-item" aria-label="态势总览" title="态势总览">
          <el-icon><Odometer /></el-icon>
          <span>态势总览</span>
        </router-link>
        <router-link to="/events" class="nav-item" aria-label="安全事件" title="安全事件">
          <el-icon><List /></el-icon>
          <span>安全事件</span>
        </router-link>
        <router-link to="/analysis" class="nav-item" aria-label="研判工作台" title="研判工作台">
          <el-icon><ChatLineSquare /></el-icon>
          <span>研判工作台</span>
        </router-link>
        <router-link to="/engines" class="nav-item" aria-label="检测引擎" title="检测引擎">
          <el-icon><Cpu /></el-icon>
          <span>检测引擎</span>
        </router-link>
        <router-link to="/tasks" class="nav-item" aria-label="检测任务" title="检测任务">
          <el-icon><Tickets /></el-icon>
          <span>检测任务</span>
        </router-link>
        <router-link to="/policies" class="nav-item" aria-label="响应策略" title="响应策略">
          <el-icon><SwitchButton /></el-icon>
          <span>响应策略</span>
        </router-link>
      </nav>

      <div class="sidebar-footer"><span class="version-pill mono">v{{ version }}</span></div>
    </aside>

    <div class="main-area">
      <header class="topbar">
        <div class="topbar-title">
          <h1>{{ pageTitle }}</h1>
          <p v-if="route.name !== 'dashboard'">{{ pageSubtitle }}</p>
        </div>
        <div class="topbar-meta">
          <span class="topbar-date"><el-icon><Calendar /></el-icon>{{ today }}</span>
        </div>
      </header>

      <main class="content">
        <router-view />
      </main>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import {
  Calendar,
  ChatLineSquare,
  Cpu,
  List,
  Odometer,
  SwitchButton,
  Tickets,
} from '@element-plus/icons-vue'

import logo from '@/assets/logo.svg'
import { version } from '../../package.json'

const route = useRoute()
const pageTitle = computed(() => route.meta.title ?? '安全运营台')
const pageSubtitle = computed(() => route.meta.subtitle ?? 'LLM 增强型智能威胁检测与响应平台')
const today = new Intl.DateTimeFormat('zh-CN', {
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
}).format(new Date())

</script>
