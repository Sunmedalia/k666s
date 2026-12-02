package ir

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"sigs.k8s.io/yaml"
)

const (
	DefaultProbeImage     = "busybox:1.36"
	DefaultDebugImage     = "busybox:1.36"
	DefaultEBPFImage      = "k666s-ebpf-probe:latest"
	DefaultProbeNamespace = "kube-system"
)

// IRConfig persists offline air-gapped IR settings from ~/.config/k666s/ir.yaml
// (overridable by K666S_IR_CONFIG, environment variables, and explicit CLI flags).
type IRConfig struct {
	ImageRegistryPrefix string   `json:"imageRegistryPrefix,omitempty" yaml:"imageRegistryPrefix,omitempty"`
	ProbeImage          string   `json:"probeImage,omitempty" yaml:"probeImage,omitempty"`
	DebugImage          string   `json:"debugImage,omitempty" yaml:"debugImage,omitempty"`
	EBPFImage           string   `json:"ebpfImage,omitempty" yaml:"ebpfImage,omitempty"`
	ProbeNamespace      string   `json:"probeNamespace,omitempty" yaml:"probeNamespace,omitempty"`
	PolicyDir           string   `json:"policyDir,omitempty" yaml:"policyDir,omitempty"`
	Exceptions          []string `json:"exceptions,omitempty" yaml:"exceptions,omitempty"`
	Frameworks          []string `json:"frameworks,omitempty" yaml:"frameworks,omitempty"`
	IOCFile             string   `json:"iocFile,omitempty" yaml:"iocFile,omitempty"`
	ConfigPath          string   `json:"-" yaml:"-"`
}

// DefaultIRConfigPath returns ~/.config/k666s/ir.yaml.
func DefaultIRConfigPath() string {
	if envPath := strings.TrimSpace(os.Getenv("K666S_IR_CONFIG")); envPath != "" {
		return expandHomePath(envPath)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "k666s", "ir.yaml")
}

// LoadIRConfig reads the offline IR configuration file (if present) and applies environment overrides.
// When explicitPath is empty and ~/.config/k666s/ir.yaml does not exist, returns default config without error.
func LoadIRConfig(explicitPath string) (*IRConfig, error) {
	cfg := &IRConfig{
		ProbeNamespace: DefaultProbeNamespace,
	}

	path := strings.TrimSpace(explicitPath)
	mustExist := path != ""
	if path == "" {
		path = DefaultIRConfigPath()
	} else {
		path = expandHomePath(path)
	}

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			if mustExist || !os.IsNotExist(err) {
				return nil, fmt.Errorf("read IR config %q: %w", path, err)
			}
		} else {
			if err := yaml.Unmarshal(data, cfg); err != nil {
				return nil, fmt.Errorf("parse IR config %q: %w", path, err)
			}
			cfg.ConfigPath = path
		}
	}

	// Environment variable overrides (higher precedence than ir.yaml, lower than explicit CLI flags)
	if v := strings.TrimSpace(os.Getenv("K666S_IR_REGISTRY_PREFIX")); v != "" {
		cfg.ImageRegistryPrefix = v
	}
	if v := strings.TrimSpace(os.Getenv("K666S_IR_PROBE_IMAGE")); v != "" {
		cfg.ProbeImage = v
	}
	if v := strings.TrimSpace(os.Getenv("K666S_IR_DEBUG_IMAGE")); v != "" {
		cfg.DebugImage = v
	}
	if v := strings.TrimSpace(os.Getenv("K666S_IR_EBPF_IMAGE")); v != "" {
		cfg.EBPFImage = v
	}
	if v := strings.TrimSpace(os.Getenv("K666S_IR_POLICY_DIR")); v != "" {
		cfg.PolicyDir = v
	}
	if v := strings.TrimSpace(os.Getenv("K666S_IR_EXCEPTIONS")); v != "" {
		for _, item := range strings.Split(v, ",") {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				cfg.Exceptions = append(cfg.Exceptions, trimmed)
			}
		}
	}
	if v := strings.TrimSpace(os.Getenv("K666S_IR_IOC_FILE")); v != "" {
		cfg.IOCFile = v
	}

	if cfg.ProbeNamespace == "" {
		cfg.ProbeNamespace = DefaultProbeNamespace
	}
	cfg.PolicyDir = expandHomePath(strings.TrimSpace(cfg.PolicyDir))
	cfg.IOCFile = expandHomePath(strings.TrimSpace(cfg.IOCFile))
	for i := range cfg.Exceptions {
		cfg.Exceptions[i] = expandHomePath(strings.TrimSpace(cfg.Exceptions[i]))
	}
	return cfg, nil
}

// ResolveProbeImage resolves the effective static node probe image.
func (c *IRConfig) ResolveProbeImage(cliFlag string, flagChanged bool) string {
	return c.resolveImage(cliFlag, flagChanged, c.ProbeImage, DefaultProbeImage)
}

// ResolveDebugImage resolves the effective ephemeral debug container image.
func (c *IRConfig) ResolveDebugImage(cliFlag string, flagChanged bool) string {
	cfgImg := c.DebugImage
	if cfgImg == "" {
		cfgImg = c.ProbeImage
	}
	return c.resolveImage(cliFlag, flagChanged, cfgImg, DefaultDebugImage)
}

// ResolveEBPFImage resolves the effective CO-RE eBPF node collector image.
func (c *IRConfig) ResolveEBPFImage(cliFlag string, flagChanged bool) string {
	return c.resolveImage(cliFlag, flagChanged, c.EBPFImage, DefaultEBPFImage)
}

func (c *IRConfig) resolveImage(cliFlag string, flagChanged bool, cfgImg, fallback string) string {
	if flagChanged && strings.TrimSpace(cliFlag) != "" {
		return strings.TrimSpace(cliFlag)
	}
	img := strings.TrimSpace(cfgImg)
	if img == "" {
		img = strings.TrimSpace(cliFlag)
	}
	if img == "" {
		img = fallback
	}
	if c == nil || strings.TrimSpace(c.ImageRegistryPrefix) == "" {
		return img
	}
	prefix := strings.TrimRight(strings.TrimSpace(c.ImageRegistryPrefix), "/")
	if strings.HasPrefix(img, prefix+"/") || hasExplicitRegistryHost(img) {
		return img
	}
	return prefix + "/" + strings.TrimLeft(img, "/")
}

func hasExplicitRegistryHost(img string) bool {
	slash := strings.IndexByte(img, '/')
	if slash <= 0 {
		return false
	}
	first := img[:slash]
	return strings.Contains(first, ".") || strings.Contains(first, ":") || first == "localhost"
}

func expandHomePath(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}
