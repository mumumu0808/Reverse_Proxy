import { flushPromises, mount } from '@vue/test-utils'
import ElementPlus, { ElMessageBox } from 'element-plus'
import { afterEach, expect, it, vi } from 'vitest'
import i18n from '../locales'
import Forward from './Forward.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), delete: vi.fn() }))
vi.mock('../api', () => ({ default: api }))
const width = window.innerWidth
afterEach(() => {
  window.innerWidth = width
  vi.clearAllMocks()
})

it('shows every action on a card at phone width and a table otherwise', async () => {
  api.get.mockImplementation((path) =>
    Promise.resolve({
      data:
        path === '/api/forwards'
          ? [
              {
                id: 'f1',
                name: 'SSH',
                proto: 'tcp',
                listen: '127.0.0.1:18812',
                targets: ['10.0.0.2:22'],
                enabled: true
              }
            ]
          : []
    })
  )
  api.post.mockResolvedValue({ data: {} })
  window.innerWidth = 375
  const wrapper = mount(Forward, { global: { plugins: [ElementPlus, i18n] } })
  await flushPromises()
  const card = wrapper.find('.forward-card')
  expect(card.text()).toContain('127.0.0.1:18812')
  expect(card.findAll('button')).toHaveLength(3)
  await card.find('.el-switch').trigger('click')
  expect(api.post).toHaveBeenCalledWith('/api/forwards/f1/toggle')

  window.innerWidth = 1280
  window.dispatchEvent(new Event('resize'))
  await flushPromises()
  expect(wrapper.find('.forward-card').exists()).toBe(false)
  expect(wrapper.find('.el-table').exists()).toBe(true)
  wrapper.unmount()
})

it('asks before Cancel discards unsaved changes', async () => {
  api.get.mockResolvedValue({ data: [] })
  const confirm = vi.spyOn(ElMessageBox, 'confirm').mockRejectedValue('cancel')
  const wrapper = mount(Forward, {
    global: { plugins: [ElementPlus, i18n], stubs: { teleport: true, ElSelect: true } }
  })
  await flushPromises()
  await wrapper.find('.el-button--primary').trigger('click')
  await flushPromises()
  const dialog = wrapper.findComponent({ name: 'ElDialog' })
  const cancel = () => dialog.findAll('.el-dialog__footer button')[0].trigger('click')
  await dialog.find('input').setValue('draft')
  await cancel()
  await flushPromises()
  expect(confirm).toHaveBeenCalledTimes(1)
  expect(dialog.props('modelValue')).toBe(true)

  confirm.mockResolvedValue('confirm')
  await cancel()
  await flushPromises()
  expect(dialog.props('modelValue')).toBe(false)
  confirm.mockRestore()
  wrapper.unmount()
})
