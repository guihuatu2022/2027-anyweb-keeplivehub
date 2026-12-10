package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"site-keepalive/internal/browser"
	"site-keepalive/internal/config"
	"site-keepalive/internal/db"
)

// fontSearchDirs 是中文字体的常见安装目录。
var fontSearchDirs = []string{
	"/usr/share/fonts",
	"/usr/local/share/fonts",
	"/usr/share/fonts/truetype",
}

// cjkFontKeywords 用于识别中文字体文件名（小写匹配）。
var cjkFontKeywords = []string{
	"noto", "cjk", "wqy", "droidsansfallback", "sourcehan", "simsun", "msyh", "pingfang",
}

// runCheckEnv 执行一键环境自检（SPEC 7.2），供无图形界面的 VPS 远程排错使用。
func runCheckEnv(opts *config.Options) error {
	out := os.Stdout
	failures := 0
	warnings := 0

	fmt.Fprintf(out, "\n================ AnyWeb 保活系统环境自检 ================\n")
	fmt.Fprintf(out, "自检时间：%s\n\n", config.FormatTime(time.Now()))

	// ---------- 1/6 运行平台 ----------
	fmt.Fprintf(out, "[1/6] 运行平台\n")
	fmt.Fprintf(out, "      操作系统/架构：%s/%s\n", runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(out, "      Go 运行时    ：%s\n", runtime.Version())
	fmt.Fprintf(out, "      程序版本      ：%s\n", version)
	if cgo, ok := buildSetting("CGO_ENABLED"); ok {
		fmt.Fprintf(out, "      CGO_ENABLED  ：%s\n", cgo)
		if cgo != "0" {
			warnings++
			fmt.Fprintf(out, "  [ 警告 ] 当前二进制启用了 CGO，与纯静态交付要求不一致\n")
		}
	}
	if runtime.GOOS != "linux" {
		warnings++
		fmt.Fprintf(out, "  [ 警告 ] 当前不是 Linux 环境，浏览器与字体检测结果仅供参考\n")
	} else {
		fmt.Fprintf(out, "  [ 正常 ] 运行平台可用于生产部署\n")
	}

	// ---------- 2/6 数据目录 ----------
	fmt.Fprintf(out, "\n[2/6] 数据目录与写权限\n")
	dataDir, err := filepath.Abs(opts.DataDir)
	if err != nil {
		failures++
		fmt.Fprintf(out, "  [ 失败 ] 无法解析数据目录 %q：%v\n", opts.DataDir, err)
	} else {
		fmt.Fprintf(out, "      数据目录      ：%s\n", dataDir)
		if err := config.EnsureDirs(dataDir); err != nil {
			failures++
			fmt.Fprintf(out, "  [ 失败 ] %v\n", err)
		} else {
			if err := probeWritable(dataDir); err != nil {
				failures++
				fmt.Fprintf(out, "  [ 失败 ] 数据目录不可写：%v\n", err)
			} else {
				fmt.Fprintf(out, "  [ 正常 ] 数据目录可读写\n")
			}
			if info, statErr := os.Stat(dataDir); statErr == nil && runtime.GOOS != "windows" {
				if perm := info.Mode().Perm(); perm&0o077 != 0 {
					warnings++
					fmt.Fprintf(out, "  [ 警告 ] 数据目录权限为 %04o，建议收紧为 0700（chmod 700 %s）\n", perm, dataDir)
				}
			}
			fmt.Fprintf(out, "      截图目录      ：%s\n", filepath.Join(dataDir, config.ScreenshotDirName))
			fmt.Fprintf(out, "      临时目录      ：%s\n", filepath.Join(dataDir, config.TempDirName))
		}
	}

	// ---------- 3/6 主密钥 ----------
	fmt.Fprintf(out, "\n[3/6] AES-256 主密钥\n")
	cfg, loadErr := config.Load(opts, os.Getenv)
	if loadErr != nil {
		failures++
		fmt.Fprintf(out, "  [ 失败 ] %v\n", loadErr)
	} else {
		switch cfg.MasterKeySource {
		case config.MasterKeySourceEnv:
			fmt.Fprintf(out, "      来源          ：环境变量 %s\n", config.EnvMasterKey)
		case config.MasterKeySourceFile:
			fmt.Fprintf(out, "      来源          ：本地密钥文件 %s\n", cfg.MasterKeyPath)
		case config.MasterKeySourceGenerated:
			fmt.Fprintf(out, "      来源          ：本次自检自动生成 %s\n", cfg.MasterKeyPath)
		}
		fmt.Fprintf(out, "      密钥指纹      ：%s\n", cfg.MasterKeyFingerprint)
		if cfg.MasterKeyPath != "" {
			if info, statErr := os.Stat(cfg.MasterKeyPath); statErr == nil {
				if runtime.GOOS != "windows" && info.Mode().Perm() != config.KeyFilePerm {
					warnings++
					fmt.Fprintf(out, "  [ 警告 ] 主密钥文件权限为 %04o，建议为 0600\n", info.Mode().Perm())
				}
			}
		}
		fmt.Fprintf(out, "  [ 正常 ] 主密钥已就绪（长度 32 字节，AES-256-GCM）\n")
	}

	// ---------- 4/6 SQLite ----------
	fmt.Fprintf(out, "\n[4/6] 纯 Go SQLite 数据库\n")
	if loadErr != nil {
		failures++
		fmt.Fprintf(out, "  [ 失败 ] 主密钥不可用，跳过数据库检查\n")
	} else {
		cipher, err := cfg.Cipher()
		if err != nil {
			failures++
			fmt.Fprintf(out, "  [ 失败 ] 构造加解密器失败：%v\n", err)
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			store, openErr := db.Open(ctx, cfg.DBPath(), cipher)
			cancel()
			if openErr != nil {
				failures++
				fmt.Fprintf(out, "  [ 失败 ] 打开数据库失败：%v\n", openErr)
			} else {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				schema, schemaErr := store.SchemaVersion(ctx)
				cancel()
				closeErr := store.Close()
				switch {
				case schemaErr != nil:
					failures++
					fmt.Fprintf(out, "  [ 失败 ] 读取数据库版本失败：%v\n", schemaErr)
				case closeErr != nil:
					warnings++
					fmt.Fprintf(out, "  [ 警告 ] 关闭数据库时出现异常：%v\n", closeErr)
				default:
					fmt.Fprintf(out, "      数据库文件    ：%s\n", cfg.DBPath())
					fmt.Fprintf(out, "      表结构版本    ：v%d\n", schema)
					fmt.Fprintf(out, "  [ 正常 ] modernc.org/sqlite 可用（无需 CGO），数据库已就绪\n")
				}
			}
		}
	}

	// ---------- 5/6 Chromium ----------
	fmt.Fprintf(out, "\n[5/6] 宿主机 Chromium / Chrome\n")
	chromePath, chromeVersion, chromeErr := detectChromium()
	if chromeErr != nil {
		failures++
		fmt.Fprintf(out, "  [ 失败 ] %v\n", chromeErr)
		fmt.Fprintf(out, "           安装示例：apt-get install -y chromium 或使用 CHROME_PATH 指定路径\n")
	} else {
		fmt.Fprintf(out, "      可执行文件    ：%s\n", chromePath)
		fmt.Fprintf(out, "      版本          ：%s\n", chromeVersion)
		fmt.Fprintf(out, "  [ 正常 ] 浏览器已就绪\n")
	}

	// ---------- 6/6 中文字体 ----------
	fmt.Fprintf(out, "\n[6/6] 中文字体（避免截图中文字变方块）\n")
	fonts := detectCJKFonts()
	if len(fonts) == 0 {
		warnings++
		fmt.Fprintf(out, "  [ 警告 ] 未检测到中文字体，截图中的中文可能显示为方块\n")
		fmt.Fprintf(out, "           安装示例：apt-get install -y fonts-noto-cjk\n")
	} else {
		for index, font := range fonts {
			if index >= 3 {
				break
			}
			fmt.Fprintf(out, "      字体文件      ：%s\n", font)
		}
		fmt.Fprintf(out, "  [ 正常 ] 已检测到中文字体\n")
	}

	fmt.Fprintf(out, "\n================ 自检结果：%d 项失败，%d 项警告 ================\n", failures, warnings)
	if failures > 0 {
		return fmt.Errorf("环境自检未通过：%d 项必须解决的问题（详见上方报告）", failures)
	}
	fmt.Fprintf(out, "环境就绪，可直接启动服务（默认监听 %s）。\n\n", config.DefaultAddr)
	return nil
}

// buildSetting 从构建信息中读取指定设置（如 CGO_ENABLED）。
func buildSetting(key string) (string, bool) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "", false
	}
	for _, setting := range info.Settings {
		if setting.Key == key {
			return setting.Value, true
		}
	}
	return "", false
}

// probeWritable 在数据目录内写入并删除探针文件，验证真实可写性。
func probeWritable(dir string) error {
	probe := filepath.Join(dir, ".checkenv-probe")
	if err := os.WriteFile(probe, []byte("ok"), config.KeyFilePerm); err != nil {
		return err
	}
	if err := os.Remove(probe); err != nil {
		return err
	}
	return nil
}

// detectChromium 复用 browser 包的宿主机浏览器探测（CHROME_PATH → PATH → 标准安装路径）。
func detectChromium() (string, string, error) {
	path, err := browser.DetectChromium("")
	if err != nil {
		return "", "", err
	}
	return path, browser.ChromiumVersion(path), nil
}

// detectCJKFonts 扫描常见字体目录，返回最多 5 个中文字体文件路径。
func detectCJKFonts() []string {
	found := make([]string, 0, 5)
	for _, root := range fontSearchDirs {
		if len(found) >= 5 {
			break
		}
		walkErr := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				// 字体目录常有权限受限的子目录，跳过即可。
				return nil
			}
			if len(found) >= 5 {
				return filepath.SkipAll
			}
			if entry.IsDir() {
				return nil
			}
			lowered := strings.ToLower(path)
			for _, keyword := range cjkFontKeywords {
				if strings.Contains(lowered, keyword) {
					found = append(found, path)
					break
				}
			}
			return nil
		})
		if walkErr != nil && !errors.Is(walkErr, fs.SkipAll) {
			continue
		}
	}
	return found
}
