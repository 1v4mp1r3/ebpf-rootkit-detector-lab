package rules

import (
	"encoding/json"
	"os"
)

type Config struct {
	AllowedExecPrefixes []string `json:"allowed_exec_prefixes"`
	SensitiveWritePaths []string `json:"sensitive_write_paths"`
	SuspiciousPorts     []int    `json:"suspicious_ports"`
	ServiceParents      []string `json:"service_parents"`
	ShellPaths          []string `json:"shell_paths"`
	TempExecPrefixes    []string `json:"temp_exec_prefixes"`
}

func DefaultConfig() Config {
	return Config{
		AllowedExecPrefixes: []string{
			"/bin/",
			"/sbin/",
			"/usr/bin/",
			"/usr/sbin/",
			"/usr/lib/",
			"/usr/local/bin/",
			"/usr/local/sbin/",
		},
		SensitiveWritePaths: []string{
			"/etc/ld.so.preload",
			"/etc/passwd",
			"/etc/shadow",
			"/etc/sudoers",
			"/boot/",
			"/lib/modules/",
			"/usr/lib/modules/",
			"/etc/modules-load.d/",
			"/proc/kallsyms",
			"/proc/sys/kernel/",
		},
		SuspiciousPorts: []int{4444, 5555, 1337, 31337, 9001},
		ServiceParents:  []string{"nginx", "apache2", "httpd", "postgres", "mysqld", "redis-server", "cron", "systemd"},
		ShellPaths:      []string{"/bin/sh", "/bin/bash", "/usr/bin/bash", "/usr/bin/zsh", "/bin/zsh", "/usr/bin/dash"},
		TempExecPrefixes: []string{
			"/tmp/",
			"/var/tmp/",
			"/dev/shm/",
			"/run/user/",
		},
	}
}

func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	if path == "" {
		return cfg, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}
