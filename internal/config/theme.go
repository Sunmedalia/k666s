package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var validSkinNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Theme defines all semantic color tokens for the TUI, YAML highlighter, Secret viewer,
// ProgressBar gauges, and dual-layer Pod/Container log colorizer.
type Theme struct {
	Name             string   `yaml:"name"`
	Primary          string   `yaml:"primary"`
	Accent           string   `yaml:"accent"`
	Cyan             string   `yaml:"cyan"`
	Green            string   `yaml:"green"`
	Yellow           string   `yaml:"yellow"`
	Red              string   `yaml:"red"`
	Peach            string   `yaml:"peach"`
	Text             string   `yaml:"text"`
	Subtext          string   `yaml:"subtext"`
	Muted            string   `yaml:"muted"`
	Border           string   `yaml:"border"`
	Surface          string   `yaml:"surface"`
	HeaderBg         string   `yaml:"headerBg"`
	SelectBg         string   `yaml:"selectBg"`
	SelectFg         string   `yaml:"selectFg"`
	BadgeText        string   `yaml:"badgeText"`
	Whitespace       string   `yaml:"whitespace"`
	LineNum          string   `yaml:"lineNum"`
	Punc             string   `yaml:"punc"`
	Debug            string   `yaml:"debug"`
	SearchBg         string   `yaml:"searchBg"`
	SearchFg         string   `yaml:"searchFg"`
	PodPalette       []string `yaml:"podPalette"`
	ContainerPalette []string `yaml:"containerPalette"`
}

var builtinThemes = map[string]Theme{
	"catppuccin-mocha": {
		Name:       "catppuccin-mocha",
		Primary:    "#89b4fa",
		Accent:     "#cba6f7",
		Cyan:       "#89dceb",
		Green:      "#a6e3a1",
		Yellow:     "#f9e2af",
		Red:        "#f38ba8",
		Peach:      "#fab387",
		Text:       "#cdd6f4",
		Subtext:    "#a6adc8",
		Muted:      "#6c7086",
		Border:     "#45475a",
		Surface:    "#1e1e2e",
		HeaderBg:   "#181825",
		SelectBg:   "#313244",
		SelectFg:   "#ffffff",
		BadgeText:  "#11111b",
		Whitespace: "#11111b",
		LineNum:    "#585b70",
		Punc:       "#9399b2",
		Debug:      "#7f849c",
		SearchBg:   "#f9e2af",
		SearchFg:   "#11111b",
		PodPalette: []string{"#89dceb", "#a6e3a1", "#cba6f7", "#fab387", "#94e2d5", "#f5c2e7"},
		ContainerPalette: []string{"#89b4fa", "#f9e2af", "#74c7ec", "#b4befe", "#eba0ac", "#f2cdcd"},
	},
	"dracula": {
		Name:       "dracula",
		Primary:    "#bd93f9",
		Accent:     "#ff79c6",
		Cyan:       "#8be9fd",
		Green:      "#50fa7b",
		Yellow:     "#f1fa8c",
		Red:        "#ff5555",
		Peach:      "#ffb86c",
		Text:       "#f8f8f2",
		Subtext:    "#bfbfbf",
		Muted:      "#6272a4",
		Border:     "#44475a",
		Surface:    "#282a36",
		HeaderBg:   "#21222c",
		SelectBg:   "#44475a",
		SelectFg:   "#ffffff",
		BadgeText:  "#282a36",
		Whitespace: "#191a21",
		LineNum:    "#6272a4",
		Punc:       "#8be9fd",
		Debug:      "#6272a4",
		SearchBg:   "#f1fa8c",
		SearchFg:   "#282a36",
		PodPalette: []string{"#8be9fd", "#50fa7b", "#ff79c6", "#ffb86c", "#bd93f9", "#f1fa8c"},
		ContainerPalette: []string{"#bd93f9", "#f1fa8c", "#8be9fd", "#ff79c6", "#50fa7b", "#ffb86c"},
	},
	"nord": {
		Name:       "nord",
		Primary:    "#88c0d0",
		Accent:     "#b48ead",
		Cyan:       "#8fbcbb",
		Green:      "#a3be8c",
		Yellow:     "#ebcb8b",
		Red:        "#bf616a",
		Peach:      "#d08770",
		Text:       "#eceff4",
		Subtext:    "#d8dee9",
		Muted:      "#616e88",
		Border:     "#4c566a",
		Surface:    "#2e3440",
		HeaderBg:   "#242933",
		SelectBg:   "#434c5e",
		SelectFg:   "#eceff4",
		BadgeText:  "#2e3440",
		Whitespace: "#242933",
		LineNum:    "#4c566a",
		Punc:       "#81a1c1",
		Debug:      "#616e88",
		SearchBg:   "#ebcb8b",
		SearchFg:   "#2e3440",
		PodPalette: []string{"#88c0d0", "#a3be8c", "#b48ead", "#d08770", "#8fbcbb", "#81a1c1"},
		ContainerPalette: []string{"#81a1c1", "#ebcb8b", "#88c0d0", "#a3be8c", "#b48ead", "#d08770"},
	},
	"light-high-contrast": {
		Name:       "light-high-contrast",
		Primary:    "#0550ae",
		Accent:     "#8250df",
		Cyan:       "#1b7c83",
		Green:      "#116329",
		Yellow:     "#9a6700",
		Red:        "#cf222e",
		Peach:      "#bc4c00",
		Text:       "#1f2328",
		Subtext:    "#57606a",
		Muted:      "#6e7781",
		Border:     "#afb8c1",
		Surface:    "#ffffff",
		HeaderBg:   "#eaeef2",
		SelectBg:   "#ddf4ff",
		SelectFg:   "#0550ae",
		BadgeText:  "#ffffff",
		Whitespace: "#f6f8fa",
		LineNum:    "#8c959f",
		Punc:       "#57606a",
		Debug:      "#6e7781",
		SearchBg:   "#fff8c5",
		SearchFg:   "#1f2328",
		PodPalette: []string{"#0550ae", "#116329", "#8250df", "#bc4c00", "#1b7c83", "#9a6700"},
		ContainerPalette: []string{"#0969da", "#9a6700", "#1a7f37", "#6639ba", "#cf222e", "#1b7c83"},
	},
}

// DefaultTheme returns a fresh copy of the default catppuccin-mocha theme.
func DefaultTheme() *Theme {
	t := builtinThemes["catppuccin-mocha"]
	return &t
}

// BuiltinSkinNames returns sorted names of all built-in skins.
func BuiltinSkinNames() []string {
	out := make([]string, 0, len(builtinThemes))
	for name := range builtinThemes {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// AvailableSkins lists built-in skins plus any custom *.yaml files in <configDir>/skins/.
func AvailableSkins(configDir string) []string {
	seen := make(map[string]bool)
	for _, n := range BuiltinSkinNames() {
		seen[n] = true
	}
	if configDir != "" {
		entries, err := os.ReadDir(filepath.Join(configDir, "skins"))
		if err == nil {
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				name := e.Name()
				if strings.HasSuffix(name, ".yaml") {
					seen[strings.TrimSuffix(name, ".yaml")] = true
				} else if strings.HasSuffix(name, ".yml") {
					seen[strings.TrimSuffix(name, ".yml")] = true
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// LoadTheme resolves skinName from <configDir>/skins/<skinName>.yaml first, then built-ins,
// overlaying any missing fields from DefaultTheme() so partial YAML skin files always work cleanly.
func LoadTheme(configDir, skinName string) (*Theme, error) {
	rawName := strings.TrimSpace(skinName)
	if rawName == "" {
		return DefaultTheme(), nil
	}
	if !validSkinNameRe.MatchString(rawName) || strings.Contains(rawName, "..") {
		return DefaultTheme(), fmt.Errorf("invalid skin name %q", skinName)
	}
	nameLower := strings.ToLower(rawName)

	if configDir != "" {
		skinsDir := filepath.Clean(filepath.Join(configDir, "skins"))
		candidates := []string{rawName}
		if nameLower != rawName {
			candidates = append(candidates, nameLower)
		}
		for _, cand := range candidates {
			for _, ext := range []string{".yaml", ".yml"} {
				p := filepath.Join(skinsDir, cand+ext)
				rel, rerr := filepath.Rel(skinsDir, p)
				if rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
					return DefaultTheme(), fmt.Errorf("skin path escapes skins directory: %q", skinName)
				}
				if data, err := os.ReadFile(p); err == nil {
					base := DefaultTheme()
					if bt, ok := builtinThemes[nameLower]; ok {
						cp := bt
						base = &cp
					}
					var overlay Theme
					if yerr := yaml.Unmarshal(data, &overlay); yerr != nil {
						return DefaultTheme(), yerr
					}
					merged := mergeTheme(*base, overlay)
					if merged.Name == "" {
						merged.Name = rawName
					}
					return &merged, nil
				}
			}
		}
	}

	if bt, ok := builtinThemes[nameLower]; ok {
		cp := bt
		return &cp, nil
	}
	return DefaultTheme(), nil
}

func mergeTheme(base, ov Theme) Theme {
	pick := func(a, b string) string {
		if strings.TrimSpace(b) != "" {
			return strings.TrimSpace(b)
		}
		return a
	}
	out := Theme{
		Name:             pick(base.Name, ov.Name),
		Primary:          pick(base.Primary, ov.Primary),
		Accent:           pick(base.Accent, ov.Accent),
		Cyan:             pick(base.Cyan, ov.Cyan),
		Green:            pick(base.Green, ov.Green),
		Yellow:           pick(base.Yellow, ov.Yellow),
		Red:              pick(base.Red, ov.Red),
		Peach:            pick(base.Peach, ov.Peach),
		Text:             pick(base.Text, ov.Text),
		Subtext:          pick(base.Subtext, ov.Subtext),
		Muted:            pick(base.Muted, ov.Muted),
		Border:           pick(base.Border, ov.Border),
		Surface:          pick(base.Surface, ov.Surface),
		HeaderBg:         pick(base.HeaderBg, ov.HeaderBg),
		SelectBg:         pick(base.SelectBg, ov.SelectBg),
		SelectFg:         pick(base.SelectFg, ov.SelectFg),
		BadgeText:        pick(base.BadgeText, ov.BadgeText),
		Whitespace:       pick(base.Whitespace, ov.Whitespace),
		LineNum:          pick(base.LineNum, ov.LineNum),
		Punc:             pick(base.Punc, ov.Punc),
		Debug:            pick(base.Debug, ov.Debug),
		SearchBg:         pick(base.SearchBg, ov.SearchBg),
		SearchFg:         pick(base.SearchFg, ov.SearchFg),
		PodPalette:       base.PodPalette,
		ContainerPalette: base.ContainerPalette,
	}
	if len(ov.PodPalette) > 0 {
		out.PodPalette = append([]string(nil), ov.PodPalette...)
	}
	if len(ov.ContainerPalette) > 0 {
		out.ContainerPalette = append([]string(nil), ov.ContainerPalette...)
	}
	return out
}
