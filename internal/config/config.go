package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ViewColumnConfig customizes visible columns and default sort for a resource kind or GVR.
type ViewColumnConfig struct {
	Columns  []string `yaml:"columns"`
	SortBy   string   `yaml:"sortBy"`
	SortDesc bool     `yaml:"sortDesc"`
}

// LogConfig controls log ring buffer sizing, stream concurrency cap, and default JSON fields.
type LogConfig struct {
	MaxLines          int      `yaml:"maxLines"`
	MaxStreams         int      `yaml:"maxStreams"`
	DefaultJSONFields []string `yaml:"defaultJsonFields"`
}

// Config holds user-configurable k666s preferences (100% optional; zero-config defaults work out of the box).
type Config struct {
	ConfigDir       string                      `yaml:"-"`
	Skin            string                      `yaml:"skin"`
	NoWatch         bool                        `yaml:"noWatch"`
	RefreshInterval time.Duration               `yaml:"refreshInterval"`
	Logs            LogConfig                   `yaml:"logs"`
	Views           map[string]ViewColumnConfig `yaml:"views"`
}

type viewsFile struct {
	Views map[string]ViewColumnConfig `yaml:"views"`
}

// DefaultConfig returns the zero-config baseline matching k666s defaults.
func DefaultConfig() *Config {
	return &Config{
		ConfigDir:       DefaultConfigDir(),
		Skin:            "catppuccin-mocha",
		NoWatch:         false,
		RefreshInterval: 4 * time.Second,
		Logs: LogConfig{
			MaxLines:   20000,
			MaxStreams: 32,
		},
		Views: make(map[string]ViewColumnConfig),
	}
}

// DefaultConfigDir returns $XDG_CONFIG_HOME/k666s or ~/.config/k666s.
func DefaultConfigDir() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "k666s")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".k666s"
	}
	return filepath.Join(home, ".config", "k666s")
}

// Load reads config.yaml, views.yaml, skins/<skin>.yaml, and plugins.yaml from configPath
// (which may be empty for XDG default, a directory path, or a specific config.yaml file path).
// Missing files are NOT errors: zero-config defaults are returned cleanly.
func Load(configPath string, skinOverride string) (*Config, *Theme, *PluginRegistry, error) {
	cfg := DefaultConfig()
	var cfgFile string
	if strings.TrimSpace(configPath) != "" {
		info, err := os.Stat(configPath)
		if err == nil && info.IsDir() {
			cfg.ConfigDir = configPath
			cfgFile = filepath.Join(configPath, "config.yaml")
		} else {
			cfgFile = configPath
			cfg.ConfigDir = filepath.Dir(configPath)
		}
	} else {
		cfgFile = filepath.Join(cfg.ConfigDir, "config.yaml")
	}

	if data, err := os.ReadFile(cfgFile); err == nil {
		if yerr := yaml.Unmarshal(data, cfg); yerr != nil {
			return nil, nil, nil, yerr
		}
	}
	if cfg.Skin == "" {
		cfg.Skin = "catppuccin-mocha"
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = 4 * time.Second
	}
	if cfg.Logs.MaxLines <= 0 {
		cfg.Logs.MaxLines = 20000
	}
	if cfg.Logs.MaxStreams <= 0 {
		cfg.Logs.MaxStreams = 32
	}
	if cfg.Views == nil {
		cfg.Views = make(map[string]ViewColumnConfig)
	} else {
		// Normalize config.yaml views keys to lowercase so ViewFor() always matches.
		norm := make(map[string]ViewColumnConfig, len(cfg.Views))
		for k, v := range cfg.Views {
			if lk := strings.ToLower(strings.TrimSpace(k)); lk != "" {
				norm[lk] = v
			}
		}
		cfg.Views = norm
	}

	var loadErrs []error

	// Optional views.yaml overlay
	viewsPath := filepath.Join(cfg.ConfigDir, "views.yaml")
	if data, err := os.ReadFile(viewsPath); err == nil {
		var vf viewsFile
		if yerr := yaml.Unmarshal(data, &vf); yerr != nil {
			loadErrs = append(loadErrs, fmt.Errorf("views.yaml: %w", yerr))
		} else {
			for k, v := range vf.Views {
				if lk := strings.ToLower(strings.TrimSpace(k)); lk != "" {
					cfg.Views[lk] = v
				}
			}
		}
	} else if !os.IsNotExist(err) {
		loadErrs = append(loadErrs, fmt.Errorf("views.yaml: %w", err))
	}

	activeSkin := cfg.Skin
	if strings.TrimSpace(skinOverride) != "" {
		activeSkin = strings.TrimSpace(skinOverride)
		cfg.Skin = activeSkin
	}
	theme, err := LoadTheme(cfg.ConfigDir, activeSkin)
	if err != nil {
		// Fall back gracefully to default theme while surfacing load error.
		theme = DefaultTheme()
		loadErrs = append(loadErrs, fmt.Errorf("skin %q: %w", activeSkin, err))
	}

	pluginsPath := filepath.Join(cfg.ConfigDir, "plugins.yaml")
	plugins, perr := LoadPlugins(pluginsPath)
	if perr != nil {
		plugins = NewPluginRegistry(nil)
		loadErrs = append(loadErrs, fmt.Errorf("plugins.yaml: %w", perr))
	}

	return cfg, theme, plugins, errors.Join(loadErrs...)
}

// ViewFor returns optional column/sort customization for a ResourceKind or GVR string.
func (c *Config) ViewFor(keys ...string) (ViewColumnConfig, bool) {
	if c == nil || len(c.Views) == 0 {
		return ViewColumnConfig{}, false
	}
	for _, k := range keys {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" {
			continue
		}
		if v, ok := c.Views[lk]; ok {
			return v, true
		}
	}
	return ViewColumnConfig{}, false
}
