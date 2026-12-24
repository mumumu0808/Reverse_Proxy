package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
)

const (
	installedBinary   = "/usr/bin/" + binaryName
	initScriptPath    = "/etc/init.d/" + binaryName
	systemdUnitPath   = "/etc/systemd/system/" + binaryName + ".service"
	installedListPath = "/usr/share/doc/andey-proxy/files.sha256"

	payloadListName    = "files.sha256"
	maxSupportFileSize = 1 << 20
	maxSupportTotal    = 4 << 20
	rollbackDirName    = "update-rollback"
	savedConfigName    = "config.json"
)

// supportTarget 是更新包内除主程序外、允许写入系统的文件。只有这里列出的名称会被
// 安装，且内容必须先通过已签名清单的摘要核对。
type supportTarget struct {
	dest string
	mode fs.FileMode
	// guarded 的文件可能被管理员改过（启动参数、访问授权），
	// 只有内容仍与某个已安装版本一致时才更新。
	guarded bool
	luci    bool
}

func supportTargetFor(name string) (supportTarget, bool) {
	switch name {
	case "andey-proxy.init":
		return supportTarget{dest: initScriptPath, mode: 0o755, guarded: true}, true
	case "andey-proxy.service":
		return supportTarget{dest: systemdUnitPath, mode: 0o644, guarded: true}, true
	case "andey-proxy-uninstall":
		return supportTarget{dest: "/usr/bin/andey-proxy-uninstall", mode: 0o755}, true
	case "luci/usr/share/luci/menu.d/luci-app-andeyproxy.json":
		return supportTarget{dest: strings.TrimPrefix(name, "luci"), mode: 0o644, luci: true}, true
	case "luci/usr/share/rpcd/acl.d/luci-app-andeyproxy.json":
		return supportTarget{dest: strings.TrimPrefix(name, "luci"), mode: 0o644, guarded: true, luci: true}, true
	}
	for _, pattern := range []string{"luci/www/luci-static/resources/view/andeyproxy/*.js", "luci/usr/lib/lua/luci/i18n/andeyproxy.*.lmo"} {
		if ok, _ := path.Match(pattern, name); ok {
			return supportTarget{dest: strings.TrimPrefix(name, "luci"), mode: 0o644, luci: true}, true
		}
	}
	return supportTarget{}, false
}

// releasedDigests 是没有留下安装清单的旧版本（v1.5.1 及更早）附带的原始文件摘要。
// scripts/run-install.sh 使用同一份摘要，修改时须同步。
var releasedDigests = map[string][]string{
	initScriptPath: {
		"f7ab50b297fc527f8c5306d83f23d47ba4f8d3aa2a138f913b24e7e5484ad600",
		"2f51c3dba40b5bb6cdaa6fda384786742c38be6d6b3461bfbb6c97088fe2fb51",
		"b093af3fca49f3024162f9e14f134cedb9f66023b2db6e71efd48d2f0e1f3eb4",
	},
	systemdUnitPath: {"2b6ed366de7a92c49c0e4db89853d443a915fb01a876840a81f4d7a3b1e5b0b8"},
	"/usr/share/rpcd/acl.d/luci-app-andeyproxy.json": {
		"da7fed5e072cbedd3c9078025617d7c6c633cc9d3938b8e51a89959f1a2b9d3c",
		"41367de69f3a77a07a2f26ad05304607b2fd0edbcfa0d6e947363f490c00193e",
		"aeb171712ed4c2fd69a0dac6fc9a17b92224242d5551b842c7cbc7fe30c63f4e",
		"99def51120193aea0dbb0fb001d421567c0623eee26130e5c49be0f6361f1e2a",
		"514127b30bb23a0e56bd15ac62cdc0b040b9bd2a69e8a3be8300a77afeea280c",
	},
}

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// parseDigestList 解析 sha256sum 格式的清单，返回 文件名 → 摘要。
func parseDigestList(data []byte) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		if digest, name, ok := strings.Cut(line, "  "); ok && len(digest) == 64 {
			out[name] = strings.ToLower(digest)
		}
	}
	return out
}

// verifySupportFiles 用签名清单逐个核对包内附带文件。旧格式的包没有 filesSha256，
// 此时忽略全部附带文件，只更新主程序。
func verifySupportFiles(manifest *Manifest, files map[string][]byte) (map[string][]byte, error) {
	if manifest.FilesSHA256 == "" {
		return nil, nil
	}
	list, ok := files[payloadListName]
	if !ok || digestOf(list) != strings.ToLower(manifest.FilesSHA256) {
		return nil, errors.New("更新包的文件清单与签名清单不一致")
	}
	digests := parseDigestList(list)
	for name, data := range files {
		if name != payloadListName && digests[name] != digestOf(data) {
			return nil, fmt.Errorf("更新包内文件校验失败: %s", name)
		}
	}
	return files, nil
}

// savedFile 记录一个被替换的文件，用于失败时还原。
type savedFile struct {
	Dest    string      `json:"dest"`
	Mode    fs.FileMode `json:"mode"`
	Existed bool        `json:"existed"`
	Saved   string      `json:"saved,omitempty"` // 回退目录内的文件名
}

type rollbackIndex struct {
	Files []savedFile `json:"files"`
}

func rollbackDir(dir string) string { return filepath.Join(dir, rollbackDirName) }

func isRegular(name string) bool {
	info, err := os.Lstat(name)
	return err == nil && info.Mode().IsRegular()
}

func isDir(name string) bool {
	info, err := os.Stat(name)
	return err == nil && info.IsDir()
}

// applySupportFiles 更新随包附带的启动脚本、LuCI 页面与卸载程序，返回因本机修改而保留的
// 文件路径。root 仅供测试改变系统根目录；调用方负责在返回错误时执行 restoreSaved。
func applySupportFiles(root, dir string, files map[string][]byte) (kept []string, err error) {
	saved := rollbackDir(dir)
	if err := os.RemoveAll(saved); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(saved, 0o700); err != nil {
		return nil, err
	}
	var index rollbackIndex
	// 配置可能在新版本首次启动时被迁移，回退到旧程序时须一并还原。
	configPath := filepath.Join(dir, "config.json")
	if isRegular(configPath) {
		data, err := os.ReadFile(configPath)
		if err != nil {
			return nil, err
		}
		if err := writeFileAtomic(filepath.Join(saved, savedConfigName), data, 0o600); err != nil {
			return nil, err
		}
		index.Files = append(index.Files, savedFile{Dest: configPath, Mode: 0o600, Existed: true, Saved: savedConfigName})
	}
	installed := map[string]string{}
	if data, err := os.ReadFile(filepath.Join(root, installedListPath)); err == nil {
		installed = parseDigestList(data)
	}
	hasLuCI := isDir(filepath.Join(root, "/usr/share/luci")) && isDir(filepath.Join(root, "/www/luci-static"))

	type change struct {
		dest string
		mode fs.FileMode
		data []byte
	}
	var changes []change
	for name, data := range files {
		if name == payloadListName {
			changes = append(changes, change{filepath.Join(root, installedListPath), 0o644, data})
			continue
		}
		target, ok := supportTargetFor(name)
		if !ok {
			continue
		}
		dest := filepath.Join(root, target.dest)
		current, readErr := os.ReadFile(dest)
		switch {
		case target.luci && !hasLuCI:
			continue
		case !target.luci && readErr != nil:
			// 设备没有使用该服务管理方式（例如 systemd 主机上的 procd 脚本）。
			continue
		case readErr == nil && digestOf(current) == digestOf(data):
			continue
		case readErr == nil && target.guarded && !isReleased(target.dest, digestOf(current), installed[name]):
			kept = append(kept, target.dest)
			continue
		}
		changes = append(changes, change{dest, target.mode, data})
	}
	// 先保存全部旧文件与索引，再开始替换，任何时刻中断都能还原。
	for i, c := range changes {
		entry := savedFile{Dest: c.dest, Mode: c.mode}
		if current, err := os.ReadFile(c.dest); err == nil {
			entry.Existed, entry.Saved = true, fmt.Sprintf("file-%d", i)
			if info, err := os.Stat(c.dest); err == nil {
				entry.Mode = info.Mode().Perm()
			}
			if err := writeFileAtomic(filepath.Join(saved, entry.Saved), current, 0o600); err != nil {
				return nil, err
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
		index.Files = append(index.Files, entry)
	}
	data, err := json.Marshal(index)
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(saved, "index.json"), data, 0o600); err != nil {
		return nil, err
	}
	for _, c := range changes {
		if err := os.MkdirAll(filepath.Dir(c.dest), 0o755); err != nil {
			return kept, err
		}
		if err := writeFileAtomic(c.dest, c.data, c.mode); err != nil {
			return kept, fmt.Errorf("更新 %s 失败: %w", c.dest, err)
		}
		log.Printf("[update] 已更新 %s", c.dest)
	}
	return kept, nil
}

func isReleased(dest, digest, installed string) bool {
	if digest == installed {
		return true
	}
	for _, known := range releasedDigests[dest] {
		if digest == known {
			return true
		}
	}
	return false
}

// restoreSaved 还原 applySupportFiles 替换过的文件；没有回退记录时不做任何事。
// 只有新版本已经启动过时才还原配置：旧进程仍在运行时，它持有的配置才是最新的。
func restoreSaved(dir string, withConfig bool) error {
	saved := rollbackDir(dir)
	data, err := os.ReadFile(filepath.Join(saved, "index.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var index rollbackIndex
	if err := json.Unmarshal(data, &index); err != nil {
		return err
	}
	var firstErr error
	for _, entry := range index.Files {
		if entry.Saved == savedConfigName && !withConfig {
			continue
		}
		var err error
		if entry.Existed {
			var content []byte
			if content, err = os.ReadFile(filepath.Join(saved, filepath.Base(entry.Saved))); err == nil {
				err = writeFileAtomic(entry.Dest, content, entry.Mode)
			}
		} else if err = os.Remove(entry.Dest); os.IsNotExist(err) {
			err = nil
		}
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("还原 %s 失败: %w", entry.Dest, err)
		}
	}
	if firstErr == nil {
		firstErr = os.RemoveAll(saved)
	}
	return firstErr
}

// reloadServiceManagers 让 systemd 与 LuCI 读取更新后的文件。均为尽力而为：
// 失败只影响界面缓存或下一次重载，不影响主程序。
func reloadServiceManagers() {
	if isRegular(systemdUnitPath) {
		if systemctl, err := exec.LookPath("systemctl"); err == nil {
			_ = exec.Command(systemctl, "daemon-reload").Run()
		}
	}
	if isDir("/usr/share/luci") {
		for _, pattern := range []string{"/tmp/luci-indexcache*", "/tmp/luci-modulecache*"} {
			matches, _ := filepath.Glob(pattern)
			for _, match := range matches {
				_ = os.RemoveAll(match)
			}
		}
		if isRegular("/etc/init.d/rpcd") {
			_ = exec.Command("/etc/init.d/rpcd", "restart").Run()
		}
	}
}

func writeFileAtomic(name string, data []byte, mode fs.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(name), ".andey-proxy-new-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), name)
}

func readSupportFile(r io.Reader, size int64, total *int64) ([]byte, error) {
	if size > maxSupportFileSize || *total+size > maxSupportTotal {
		return nil, errors.New("更新包内的附带文件过大")
	}
	*total += size
	return io.ReadAll(io.LimitReader(r, maxSupportFileSize))
}
