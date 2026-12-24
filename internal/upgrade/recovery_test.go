package upgrade

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func put(t *testing.T, name, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(name, mode); err != nil {
		t.Fatal(err)
	}
}

func content(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

const (
	testMenu = "luci/usr/share/luci/menu.d/luci-app-andeyproxy.json"
	testACL  = "luci/usr/share/rpcd/acl.d/luci-app-andeyproxy.json"
	testJS   = "luci/www/luci-static/resources/view/andeyproxy/new.js"
)

// openWrtRoot 模拟一台已安装本插件的 OpenWrt：init 脚本未改动，ACL 由调用方决定。
func openWrtRoot(t *testing.T, acl string) (root string, files map[string][]byte) {
	t.Helper()
	root = t.TempDir()
	put(t, root+initScriptPath, "old-init", 0o755)
	put(t, root+"/usr/share/luci/menu.d/luci-app-andeyproxy.json", "old-menu", 0o644)
	put(t, root+"/usr/share/rpcd/acl.d/luci-app-andeyproxy.json", acl, 0o644)
	put(t, root+"/www/luci-static/resources/x", "", 0o644)
	put(t, root+installedListPath, fmt.Sprintf("%s  andey-proxy.init\n%s  %s\n", digestOf([]byte("old-init")), digestOf([]byte("old-acl")), testACL), 0o644)
	files = map[string][]byte{
		"andey-proxy.init": []byte("new-init"), "andey-proxy.service": []byte("new-unit"),
		testMenu: []byte("new-menu"), testACL: []byte("new-acl"), testJS: []byte("new-js"),
		payloadListName: []byte("new-list"),
	}
	return root, files
}

func TestSupportFilesUpdateAndRestore(t *testing.T) {
	root, files := openWrtRoot(t, "customised-acl")
	dir := t.TempDir()
	put(t, filepath.Join(dir, "config.json"), "old-config", 0o600)
	kept, err := applySupportFiles(root, dir, files)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 1 || !strings.HasSuffix(kept[0], "acl.d/luci-app-andeyproxy.json") {
		t.Fatal("管理员改过的授权文件必须保留:", kept)
	}
	js := root + strings.TrimPrefix(testJS, "luci")
	for name, want := range map[string]string{
		initScriptPath: "new-init", "/usr/share/luci/menu.d/luci-app-andeyproxy.json": "new-menu",
		"/usr/share/rpcd/acl.d/luci-app-andeyproxy.json": "customised-acl", installedListPath: "new-list",
	} {
		if got := content(t, root+name); got != want {
			t.Fatalf("%s=%q want %q", name, got, want)
		}
	}
	if content(t, js) != "new-js" {
		t.Fatal("新增的页面未安装")
	}
	if info, _ := os.Stat(root + initScriptPath); info.Mode().Perm() != 0o755 {
		t.Fatal("启动脚本须可执行:", info.Mode())
	}
	if _, err := os.Stat(root + systemdUnitPath); !os.IsNotExist(err) {
		t.Fatal("procd 设备上不应写入 systemd 单元")
	}

	put(t, filepath.Join(dir, "config.json"), "migrated", 0o600)
	if err := restoreSaved(dir, true); err != nil {
		t.Fatal(err)
	}
	if content(t, root+initScriptPath) != "old-init" || content(t, filepath.Join(dir, "config.json")) != "old-config" {
		t.Fatal("旧文件未还原")
	}
	if _, err := os.Stat(js); !os.IsNotExist(err) {
		t.Fatal("新增的文件应在还原时移除")
	}
	if isDir(rollbackDir(dir)) {
		t.Fatal("还原后应清理回退目录")
	}
}

func TestSupportFilesMustMatchSignedList(t *testing.T) {
	files := map[string][]byte{"andey-proxy.init": []byte("script")}
	list := []byte(digestOf([]byte("script")) + "  andey-proxy.init\n")
	signed := &Manifest{FilesSHA256: digestOf(list)}
	if _, err := verifySupportFiles(signed, files); err == nil {
		t.Fatal("缺少清单应拒绝")
	}
	files[payloadListName] = list
	if got, err := verifySupportFiles(signed, files); err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
	files["andey-proxy.init"] = []byte("tampered")
	if _, err := verifySupportFiles(signed, files); err == nil {
		t.Fatal("内容被改动应拒绝")
	}
	if got, err := verifySupportFiles(&Manifest{}, files); err != nil || got != nil {
		t.Fatal("未签名的附带文件必须忽略:", got, err)
	}
	for _, name := range []string{"luci/etc/passwd", "luci/www/luci-static/resources/view/andeyproxy/../../x.js", "luci/www/luci-static/resources/view/andeyproxy/a/b.js", "etc/init.d/x"} {
		if _, ok := supportTargetFor(name); ok {
			t.Fatal("不应接受:", name)
		}
	}
}

func pendingUpdate(t *testing.T) (dir, exe string) {
	t.Helper()
	dir = t.TempDir()
	exe = filepath.Join(t.TempDir(), binaryName)
	put(t, exe, "new-binary", 0o755)
	put(t, exe+".bak", "old-binary", 0o755)
	if err := writeStatus(filepath.Join(dir, statusFileName), Status{State: StateRestarting, Version: "2.0.0"}); err != nil {
		t.Fatal(err)
	}
	return dir, exe
}

func TestCrashingUpdateIsRolledBack(t *testing.T) {
	dir, exe := pendingUpdate(t)
	root, files := openWrtRoot(t, "old-acl")
	put(t, filepath.Join(dir, "config.json"), "old-config", 0o600)
	if _, err := applySupportFiles(root, dir, files); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxBootAttempts; i++ {
		if guardBoot("2.0.0", dir, exe) {
			t.Fatalf("第 %d 次启动不应回退", i+1)
		}
	}
	put(t, filepath.Join(dir, "config.json"), "migrated", 0o600)
	if !guardBoot("2.0.0", dir, exe) {
		t.Fatal("反复崩溃后应回退")
	}
	if content(t, exe) != "old-binary" || content(t, root+initScriptPath) != "old-init" || content(t, filepath.Join(dir, "config.json")) != "old-config" {
		t.Fatal("回退不完整")
	}
	st := NewManager("1.0.0", dir).Status()
	if st.State != StateFailed || !strings.Contains(st.Error, "2.0.0") {
		t.Fatalf("恢复后的旧版本应显示失败原因: %+v", st)
	}
	if guardBoot("1.0.0", dir, exe) {
		t.Fatal("旧版本不应再次触发回退")
	}
}

func TestHealthyOrStoppedUpdateIsNotRolledBack(t *testing.T) {
	dir, exe := pendingUpdate(t)
	// 确认期内的正常重启不计为失败。
	for i := 0; i < maxBootAttempts*2; i++ {
		if guardBoot("2.0.0", dir, exe) {
			t.Fatal("正常停止不应累计为启动失败")
		}
		NewManager("2.0.0", dir).NoteCleanStop()
	}
	guardBoot("2.0.0", dir, exe)
	m := NewManager("2.0.0", dir)
	m.MarkStarted()
	if st := m.Status(); st.State != StateDone {
		t.Fatalf("%+v", st)
	}
	for i := 0; i < maxBootAttempts*2; i++ {
		if guardBoot("2.0.0", dir, exe) {
			t.Fatal("确认成功后不应再回退")
		}
	}
	if content(t, exe) != "new-binary" {
		t.Fatal("新程序被替换")
	}
}

func TestRollbackWithoutBackupKeepsRunning(t *testing.T) {
	dir, exe := pendingUpdate(t)
	if err := os.Remove(exe + ".bak"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxBootAttempts*2; i++ {
		if guardBoot("2.0.0", dir, exe) {
			t.Fatal("没有旧程序时不能回退")
		}
	}
}

func TestInstallBinaryChecksBeforeReplacing(t *testing.T) {
	script := func(version string) string { return "#!/bin/sh\necho " + version + "\n" }
	for _, tc := range []struct{ name, binary, wantErr string }{
		{"正常", script("2.0.0"), ""},
		{"版本不符", script("3.0.0"), "不一致"},
		{"无法运行", "#!/bin/sh\nexit 1\n", "无法在本机运行"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			exe := filepath.Join(t.TempDir(), binaryName)
			put(t, exe, "old-binary", 0o755)
			candidate := filepath.Join(dir, "candidate")
			put(t, candidate, tc.binary, 0o700)
			err := NewManager("1.0.0", dir).installBinary(candidate, exe, "2.0.0")
			if tc.wantErr == "" {
				if err != nil || content(t, exe) != tc.binary || content(t, exe+".bak") != "old-binary" {
					t.Fatal("安装失败:", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || content(t, exe) != "old-binary" {
				t.Fatal("不可用的程序不得替换现有程序:", err)
			}
			if left, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), ".andey-proxy-new-*")); len(left) != 0 {
				t.Fatal("残留临时文件:", left)
			}
		})
	}
}

func TestRequireSpace(t *testing.T) {
	m := NewManager("1.0.0", t.TempDir())
	m.freeSpace = func(string) (uint64, error) { return 10 << 20, nil }
	if err := m.requireSpace("/x", 9<<20, 0); err != nil {
		t.Fatal(err)
	}
	if err := m.requireSpace("/x", 10<<20, 0); err == nil || !strings.Contains(err.Error(), "可用空间不足") {
		t.Fatal(err)
	}
	if err := m.requireSpace("/x", 30<<20, 25<<20); err != nil {
		t.Fatal("旧备份释放的空间应计入:", err)
	}
}

// 旧进程安装更新后、重启之前，其自身的启动确认定时器不得把新版本标记为成功。
func TestOldProcessCannotConfirmUpdate(t *testing.T) {
	m := NewManager("1.0.0", t.TempDir())
	m.state = StateRestarting
	m.MarkStarted()
	if st := m.Status(); st.State != StateRestarting {
		t.Fatalf("%+v", st)
	}
}
