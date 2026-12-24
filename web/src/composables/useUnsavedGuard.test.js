import { flushPromises, mount } from '@vue/test-utils'
import { ElMessageBox } from 'element-plus'
import { afterEach, expect, it, vi } from 'vitest'
import { reactive, ref } from 'vue'
import i18n from '../locales'
import { useUnsavedGuard } from './useUnsavedGuard'

afterEach(() => vi.restoreAllMocks())

function setup() {
  const open = ref(false),
    form = reactive({ name: '' })
  let guard
  const wrapper = mount(
    {
      setup() {
        guard = useUnsavedGuard(
          () => open.value,
          () => form
        )
        return () => null
      }
    },
    { global: { plugins: [i18n] } }
  )
  return { open, form, guard, wrapper }
}

it('closes at once when nothing changed and asks when something did', async () => {
  const { open, form, guard, wrapper } = setup()
  const confirm = vi.spyOn(ElMessageBox, 'confirm').mockRejectedValue('cancel')
  open.value = true
  await flushPromises()
  const done = vi.fn()
  await guard.beforeClose(done)
  expect(done).toHaveBeenCalledTimes(1)
  expect(confirm).not.toHaveBeenCalled()

  form.name = 'draft'
  await guard.beforeClose(done)
  expect(confirm).toHaveBeenCalledTimes(1)
  expect(done).toHaveBeenCalledTimes(1)

  confirm.mockResolvedValue('confirm')
  await guard.beforeClose(done)
  expect(done).toHaveBeenCalledTimes(2)
  wrapper.unmount()
})

it('starts a new baseline each time the dialog opens', async () => {
  const { open, form, guard, wrapper } = setup()
  open.value = true
  await flushPromises()
  form.name = 'first'
  expect(guard.isDirty()).toBe(true)
  open.value = false
  await flushPromises()
  open.value = true
  await flushPromises()
  expect(guard.isDirty()).toBe(false)
  wrapper.unmount()
})
