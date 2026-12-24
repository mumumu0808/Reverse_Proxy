package upgrade

import (
	"os"
	"regexp"
	"slices"
	"testing"
)

// 安装脚本与后台升级须用同一份摘要判断文件是否被管理员改过。
func TestInstallerKnowsSameReleasedDigests(t *testing.T) {
	script, err := os.ReadFile("../../scripts/run-install.sh")
	if err != nil {
		t.Fatal(err)
	}
	got := regexp.MustCompile(`(?m)^[0-9a-f]{64}$`).FindAllString(string(script), -1)
	var want []string
	for _, digests := range releasedDigests {
		want = append(want, digests...)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("摘要不一致\n脚本: %v\n程序: %v", got, want)
	}
}
