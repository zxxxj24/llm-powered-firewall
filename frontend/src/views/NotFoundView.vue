<template>
  <div class="not-found">
    <div class="not-found-card">
      <p class="not-found-code">404</p>
      <h2>页面不存在</h2>
      <p>请求的路径不在当前阶段的导航范围内。</p>
      <el-button type="primary" @click="router.push('/')">返回态势总览</el-button>
    </div>
  </div>
</template>

<script setup lang="ts">
import { useRouter } from 'vue-router'

const router = useRouter()
</script>
