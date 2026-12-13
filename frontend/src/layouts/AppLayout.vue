<template>
  <div class="app-shell">
    <aside class="sidebar">
      <div class="brand">
        <img :src="logo" alt="LLM-Intelligent-Firewall" class="brand-logo" />
        <div class="brand-text">
          <span class="brand-name">LLM Firewall</span>
          <span class="brand-sub">Security Console</span>
        </div>
      </div>

      <nav class="nav">
        <p class="nav-caption">安全运营</p>
        <router-link to="/" class="nav-item">
          <el-icon><Odometer /></el-icon>
          <span>态势总览</span>
        </router-link>
        <router-link to="/events" class="nav-item">
          <el-icon><List /></el-icon>
          <span>安全事件</span>
        </router-link>
        <router-link to="/engines" class="nav-item">
          <el-icon><Cpu /></el-icon>
          <span>检测引擎</span>
        </router-link>
        <router-link to="/tasks" class="nav-item">
          <el-icon><Tickets /></el-icon>
          <span>检测任务</span>
        </router-link>
        <router-link to="/policies" class="nav-item">
          <el-icon><SwitchButton /></el-icon>
          <span>响应策略</span>
        </router-link>
        <router-link to="/analysis" class="nav-item">
          <el-icon><ChatLineSquare /></el-icon>
          <span>研判工作台</span>
        </router-link>

        <p class="nav-caption nav-caption-spaced">能力扩展</p>
        <div
          v-for="item in futureNav"
          :key="item.label"
          class="nav-item nav-item-disabled"
          :title="`${item.label}（规划中）`"
        >
          <el-icon><component :is="item.icon" /></el-icon>
          <span>{{ item.label }}</span>
          <span class="nav-badge">规划中</span>
        </div>
      </nav>

      <div class="sidebar-footer">
        <span class="status-dot" />
        <div>
          <strong>Phase 3</strong>
          <span>透明串接 · 实时检测 · v0.3.0</span>
        </div>
      </div>
    </aside>

    <div class="main-area">
      <header class="topbar">
        <div class="topbar-title">
          <h1>{{ pageTitle }}</h1>
          <p>{{ pageSubtitle }}</p>
        </div>
        <div class="topbar-meta">
          <el-tag effect="plain" round class="env-tag">PHASE 3 · INLINE GATEWAY</el-tag>
          <span class="topbar-date">{{ today }}</span>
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
  Aim,
  ChatLineSquare,
  Connection,
  Cpu,
  DataLine,
  List,
  Odometer,
  SwitchButton,
  Tickets,
} from '@element-plus/icons-vue'

import logo from '@/assets/logo.svg'

const route = useRoute()
const pageTitle = computed(() => route.meta.title ?? '安全运营台')
const pageSubtitle = computed(() => route.meta.subtitle ?? 'LLM 增强型智能威胁检测与响应平台')
const today = new Intl.DateTimeFormat('zh-CN', {
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
}).format(new Date())

const futureNav = [
  { label: '流量监控', icon: Connection },
  { label: '攻击检测', icon: Aim },
  { label: '事件关联', icon: DataLine },
]
</script>
