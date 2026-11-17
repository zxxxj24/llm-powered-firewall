import { apiClient } from '@/api/client'
import type {
  DetectionEngine,
  DetectionTask,
  DetectionTaskCreate,
  DetectionTaskList,
  EngineStatus,
  SampleFile,
  TaskLogs,
} from '@/api/detection-types'

export async function listEngines(): Promise<EngineStatus[]> {
  const { data } = await apiClient.get<EngineStatus[]>('/detection/engines')
  return data
}

export async function getEngine(engine: DetectionEngine): Promise<EngineStatus> {
  const { data } = await apiClient.get<EngineStatus>(`/detection/engines/${engine}`)
  return data
}

export async function listDetectionTasks(params: {
  engine?: DetectionEngine
  status?: string
  limit?: number
  offset?: number
} = {}): Promise<DetectionTaskList> {
  const { data } = await apiClient.get<DetectionTaskList>('/detection/tasks', { params })
  return data
}

export async function createDetectionTask(payload: DetectionTaskCreate): Promise<DetectionTask> {
  const { data } = await apiClient.post<DetectionTask>('/detection/tasks', payload)
  return data
}

export async function getDetectionTask(taskId: string): Promise<DetectionTask> {
  const { data } = await apiClient.get<DetectionTask>(`/detection/tasks/${taskId}`)
  return data
}

export async function getTaskLogs(
  taskId: string,
  params: { file?: string; offset?: number; limit?: number } = {},
): Promise<TaskLogs> {
  const { data } = await apiClient.get<TaskLogs>(`/detection/tasks/${taskId}/logs`, { params })
  return data
}

export async function listSamples(): Promise<SampleFile[]> {
  const { data } = await apiClient.get<SampleFile[]>('/detection/samples')
  return data
}
