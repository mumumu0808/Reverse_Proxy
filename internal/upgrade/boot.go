package upgrade

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	// maxBootAttempts 是新版本在确认正常之前允许的启动次数。须小于 init 脚本
	// respawn 的重试次数（5），否则 procd 会在回退之前就停止拉起服务。
	maxBootAttempts = 3
	// BootConfirmDelay 是新版本持续运行多久后才视为更新成功。
	BootConfirmDelay = 20 * time.Second
)

// GuardBoot 在加载配置之前调用。更新后的新版本若反复启动失败，则恢复旧程序、
// 启动脚本与配置，并以旧程序替换当前进程。正常情况下直接返回。
func GuardBoot(version, dir string) {
	exe, err := executablePath()
	if err != nil {
		return
	}
	if !guardBoot(version, dir, exe) {
		return
	}
	reloadServiceManagers()
	log.Printf("[update] 正在启动更新前的版本")
	err = syscall.Exec(exe, os.Args, os.Environ())
	// 无法原地替换时退出，由 procd/systemd 拉起已恢复的旧程序。
	log.Fatalf("[update] 启动更新前的版本失败，等待服务管理器重启: %v", err)
}

// guardBoot 记录一次启动；返回 true 表示已恢复旧版本，调用方应改为运行旧程序。
func guardBoot(version, dir, exe string) bool {
	statusPath := filepath.Join(dir, statusFileName)
	data, err := os.ReadFile(statusPath)
	if err != nil {
		return false
	}
	var status Status
	if json.Unmarshal(data, &status) != nil || status.State != StateRestarting || compareVersions(version, status.Version) != 0 {
		return false
	}
	if status.Attempts < maxBootAttempts {
		status.Attempts++
		if err := writeStatus(statusPath, status); err != nil {
			log.Printf("[update] 记录启动次数失败: %v", err)
		}
		return false
	}
	if !isRegular(exe + ".bak") {
		log.Printf("[update] 新版本 %s 多次启动失败，但没有可恢复的旧程序", version)
		return false
	}
	log.Printf("[update] 新版本 %s 连续 %d 次未能正常运行，正在恢复旧版本", version, status.Attempts)
	if err := restoreBackupAt(exe); err != nil {
		log.Printf("[update] 恢复旧程序失败: %v", err)
		return false
	}
	failed := Status{State: StateFailed, Error: fmt.Sprintf("新版本 %s 启动失败，已自动恢复到更新前的版本", version)}
	if err := restoreSaved(dir, true); err != nil {
		log.Printf("[update] %v", err)
		failed.Error += "；部分附带文件未能还原，建议重新运行 .run 安装包"
	}
	if err := writeStatus(statusPath, failed); err != nil {
		log.Printf("[update] 保存更新状态失败: %v", err)
	}
	return true
}

// NoteCleanStop 在正常停止时调用：确认期内的主动重启或关机不计为启动失败。
func (m *Manager) NoteCleanStop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state == StateRestarting && m.attempts > 0 {
		m.attempts--
		_ = m.persistStatusLocked(m.version)
	}
}
