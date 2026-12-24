// 编辑对话框的未保存保护：打开时记录初始内容，关闭前若有改动则先确认。
import { nextTick, watch } from 'vue'
import { ElMessageBox } from 'element-plus'
import { useI18n } from 'vue-i18n'

export function useUnsavedGuard(isOpen, source) {
  const { t } = useI18n()
  const snapshot = () => JSON.stringify(source())
  let baseline = '',
    asking = false

  function markClean() {
    baseline = snapshot()
  }
  // 表单控件挂载时可能规范化初始值（如数字范围），等渲染完成后再记录一次。
  async function track() {
    markClean()
    await nextTick()
    await nextTick()
    markClean()
  }
  const isDirty = () => snapshot() !== baseline

  async function beforeClose(done) {
    if (!isDirty()) return done()
    if (asking) return
    asking = true
    try {
      await ElMessageBox.confirm(t('common.unsavedMessage'), t('common.unsavedTitle'), {
        type: 'warning',
        // 不聚焦「放弃修改」，避免连按 Esc、Enter 误丢内容。
        autofocus: false,
        confirmButtonClass: 'el-button--danger',
        confirmButtonText: t('common.discardChanges'),
        cancelButtonText: t('common.keepEditing')
      })
    } catch {
      return
    } finally {
      asking = false
    }
    done()
  }

  watch(isOpen, (open) => {
    if (open) track()
  })
  return { beforeClose, isDirty, markClean, track }
}
