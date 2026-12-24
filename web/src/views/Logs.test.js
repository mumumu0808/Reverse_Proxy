import { flushPromises, mount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import i18n from '../locales'
import Logs from './Logs.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }))
vi.mock('../api', () => ({ default: api }))
vi.mock('vue-router', () => ({ useRoute: () => ({ query: {} }) }))
let wrapper
beforeEach(() => {
  i18n.global.locale.value = 'zh-CN'
  vi.stubGlobal(
    'EventSource',
    class {
      addEventListener() {}
      close() {}
    }
  )
  api.get.mockImplementation((path) =>
    Promise.resolve({ data: path === '/api/logs/settings' ? { accessMemoryOnly: false } : { entries: [] } })
  )
})
afterEach(() => {
  wrapper?.unmount()
  vi.unstubAllGlobals()
  vi.clearAllMocks()
})

it('switches access logs to memory and keeps the old state when saving fails', async () => {
  wrapper = mount(Logs, { global: { plugins: [ElementPlus, i18n] } })
  await flushPromises()
  expect(wrapper.vm.accessMemoryOnly).toBe(false)

  api.post.mockRejectedValueOnce(new Error('fail'))
  await wrapper.vm.setAccessMemoryOnly(true)
  expect(wrapper.vm.accessMemoryOnly).toBe(false)

  api.post.mockResolvedValueOnce({ data: {} })
  await wrapper.vm.setAccessMemoryOnly(true)
  expect(api.post).toHaveBeenLastCalledWith('/api/logs/settings', { accessMemoryOnly: true })
  expect(wrapper.vm.accessMemoryOnly).toBe(true)
  expect(wrapper.text()).toContain('访问日志仅保存在内存')
})
