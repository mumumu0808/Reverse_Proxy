package acme

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"andey-proxy/internal/backup"
	"andey-proxy/internal/config"
)

// 完整走一遍：旧设备导出 → 加密 → 解密 → 新设备恢复，证书与账户私钥须一致可用。
func TestCertificateBackupMovesToNewDevice(t *testing.T) {
	expires := time.Now().Add(60 * 24 * time.Hour)
	oldCfg := newTestConfig(t)
	uploaded := writeCertFiles(t, oldCfg, "up", []string{"up.example.com"}, expires)
	uploaded.Source = "uploaded"
	pending := config.CertConf{ID: "pending", Name: "pending", Domains: []string{"p.example.com"}}
	oldCfg.Certs = append(oldCfg.Certs, uploaded, pending)
	oldCfg.Settings.AdminUser, oldCfg.Settings.AdminPassHash = "admin", "hash"
	oldMgr := NewManager(oldCfg)
	accountKey, err := oldMgr.loadAccountKey()
	if err != nil {
		t.Fatal(err)
	}
	files, err := oldMgr.ExportBackup()
	if err != nil || len(files.Pairs) != 1 || files.AccountKey == "" {
		t.Fatalf("导出内容不完整: pairs=%d err=%v", len(files.Pairs), err)
	}
	plain, err := oldCfg.PlainJSON()
	if err != nil {
		t.Fatal(err)
	}
	if plain, err = backup.WithCertificates(plain, files); err != nil {
		t.Fatal(err)
	}
	sealed, err := backup.Encrypt(plain, "backup-pass-123", "test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("PRIVATE KEY")) {
		t.Fatal("备份中出现明文私钥")
	}
	if plain, err = backup.Decrypt(sealed, "backup-pass-123"); err != nil {
		t.Fatal(err)
	}

	newCfg := newTestConfig(t)
	if err := newCfg.Restore(plain); err != nil {
		t.Fatal(err)
	}
	restored, err := backup.CertificatesOf(plain)
	if err != nil {
		t.Fatal(err)
	}
	newMgr := NewManager(newCfg)
	if warnings := newMgr.RestoreBackup(restored); len(warnings) != 0 {
		t.Fatal(warnings)
	}
	pair, err := newMgr.CertificateByID("up")
	if err != nil || !coversDomains(pair, uploaded.Domains) {
		t.Fatal("恢复后的证书不可用:", err)
	}
	if key, err := newMgr.loadAccountKey(); err != nil || !key.Equal(accountKey) {
		t.Fatal("ACME 账户私钥未恢复:", err)
	}
	if got := newCfg.State().Cert("up").NotAfter; got != pairExpiry(t, files.Pairs["up"].Cert) {
		t.Fatalf("到期时间未登记，会触发多余的续签: %q", got)
	}
	info, err := os.Stat(filepath.Join(newCfg.Dir(), "certs", "up.key"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("私钥权限不正确:", info, err)
	}
	// 证书材料只进备份，不得写回配置本体。
	if again, _ := newCfg.PlainJSON(); bytes.Contains(again, []byte("certificateFiles")) {
		t.Fatal("证书材料不应留在配置中")
	}
}

func pairExpiry(t *testing.T, certPEM string) string {
	t.Helper()
	notAfter, err := parseNotAfter([]byte(certPEM))
	if err != nil {
		t.Fatal(err)
	}
	return notAfter.Format(time.RFC3339)
}

func TestCertificateRestoreEdgeCases(t *testing.T) {
	cfg := newTestConfig(t)
	now := time.Now()
	newer := writeCertFiles(t, cfg, "renewed", []string{"a.example.com"}, now.Add(80*24*time.Hour))
	missing := config.CertConf{ID: "missing", Name: "丢失的证书", Source: "uploaded", Domains: []string{"m.example.com"}}
	broken := config.CertConf{ID: "broken", Name: "损坏的证书", Domains: []string{"b.example.com"}}
	account := config.CertConf{ID: "account", Name: "占用保留名", Domains: []string{"c.example.com"}}
	escape := config.CertConf{ID: "../escape", Name: "越界", Domains: []string{"d.example.com"}}
	cfg.Certs = append(cfg.Certs, newer, missing, broken, account, escape)
	m := NewManager(cfg)
	if _, err := m.loadAccountKey(); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(m.accountKeyPath())
	current, _ := os.ReadFile(filepath.Join(cfg.Dir(), "certs", "renewed.crt"))

	oldCert, oldKey := genSelfSigned(t, []string{"a.example.com"}, now.Add(10*24*time.Hour))
	other, otherKey := genSelfSigned(t, []string{"c.example.com"}, now.Add(10*24*time.Hour))
	files := backup.Certificates{AccountKey: "not a key", Pairs: map[string]backup.CertificatePair{
		"renewed":     {Cert: string(oldCert), Key: string(oldKey)},
		"broken":      {Cert: string(oldCert), Key: string(otherKey)},
		"account":     {Cert: string(other), Key: string(otherKey)},
		"../escape":   {Cert: string(other), Key: string(otherKey)},
		"not-in-conf": {Cert: string(other), Key: string(otherKey)},
	}}
	warnings := strings.Join(m.RestoreBackup(files), "\n")
	for _, want := range []string{"账户私钥", "丢失的证书", "损坏的证书", "占用保留名", "越界"} {
		if !strings.Contains(warnings, want) {
			t.Fatalf("缺少告警 %q:\n%s", want, warnings)
		}
	}
	if after, _ := os.ReadFile(m.accountKeyPath()); !bytes.Equal(before, after) {
		t.Fatal("无效的账户私钥覆盖了现有私钥")
	}
	if after, _ := os.ReadFile(filepath.Join(cfg.Dir(), "certs", "renewed.crt")); !bytes.Equal(current, after) {
		t.Fatal("旧备份覆盖了更新的证书")
	}
	for _, path := range []string{"escape.crt", "certs/escape.crt", "certs/not-in-conf.crt"} {
		if _, err := os.Stat(filepath.Join(cfg.Dir(), path)); !os.IsNotExist(err) {
			t.Fatal("写出了不应存在的文件:", path)
		}
	}
}

func TestOldBackupWithoutCertificates(t *testing.T) {
	plain, _ := json.Marshal(map[string]any{"settings": map[string]any{}})
	files, err := backup.CertificatesOf(plain)
	if err != nil || files.AccountKey != "" || len(files.Pairs) != 0 {
		t.Fatal("旧版备份应可正常读取:", files, err)
	}
	if _, err := backup.CertificatesOf([]byte(`{"certificateFiles":"x"}`)); err == nil {
		t.Fatal("格式错误的证书数据应被拒绝")
	}
}
