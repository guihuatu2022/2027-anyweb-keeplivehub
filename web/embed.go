// Package web 通过 go:embed 把管理后台静态资源完整打包进单一 Go 二进制文件，
// 运行时不需要任何外部前端文件。
package web

import (
	"embed"
	"fmt"
	"io/fs"
)

// embedded 是编译期嵌入的静态资源集合（包含 static 目录下全部文件）。
//
//go:embed all:static
var embedded embed.FS

// FS 返回以 static 为根目录的只读文件系统，可直接用 fs.ReadFile 读取
// "index.html"、"assets/app.css" 等资源。
func FS() fs.FS {
	sub, err := fs.Sub(embedded, "static")
	if err != nil {
		// 只可能在 embed 声明与目录结构不一致时发生，属于编译期契约错误。
		panic(fmt.Sprintf("web: 初始化静态资源文件系统失败: %v", err))
	}
	return sub
}

// IndexHTML 返回管理后台单页入口内容。
func IndexHTML() ([]byte, error) {
	return fs.ReadFile(FS(), "index.html")
}
