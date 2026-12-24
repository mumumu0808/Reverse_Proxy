//go:build !linux && !darwin

// Package diskspace 查询文件系统可用空间。
package diskspace

import "errors"

// Free 在不支持的平台上返回错误。
func Free(string) (uint64, error) { return 0, errors.New("当前平台不支持查询可用空间") }
